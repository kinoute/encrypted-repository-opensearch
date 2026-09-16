/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted;

import org.opensearch.common.blobstore.BlobContainer;
import org.opensearch.common.blobstore.BlobMetadata;
import org.opensearch.common.blobstore.BlobPath;
import org.opensearch.common.blobstore.DeleteResult;
import org.opensearch.common.blobstore.InputStreamWithMetadata;
import org.opensearch.common.blobstore.support.AbstractBlobContainer;
import org.opensearch.common.cache.Cache;
import org.opensearch.repository.encrypted.security.CryptoIO;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;

final class EncryptedBlobContainer extends AbstractBlobContainer {

	private final BlobContainer storageBlobContainer;

	private final CryptoIO cryptoIo;

	private final Cache<String, byte[]> ivCache;

	EncryptedBlobContainer(final BlobPath path, final CryptoIO cryptoIo, final BlobContainer storageBlobContainer,
			final Cache<String, byte[]> ivCache) {
		super(path);
		this.storageBlobContainer = storageBlobContainer;
		this.cryptoIo = cryptoIo;
		this.ivCache = ivCache;
	}

	@Override
	public boolean blobExists(final String s) throws IOException {
		return storageBlobContainer.blobExists(s);
	}

	@Override
	public InputStream readBlob(final String s) throws IOException {
		return cryptoIo.decrypt(storageBlobContainer.readBlob(s));
	}

	// Ranged reads are what searchable snapshots run on: a remote_snapshot
	// index never downloads a whole part, it asks the blob container for the
	// few blocks Lucene is about to touch. The encrypted blob is
	// [IV][ciphertext][tag], so a plaintext range maps to a ciphertext range
	// shifted by the IV and widened left to the AES block boundary, which
	// CryptoIO then skips back over. See CryptoIO#decrypt(InputStream, byte[],
	// long) for why this works on blobs written before it existed, and for the
	// authentication it gives up.

	@Override
	public InputStream readBlob(final String blobName, final long position, final long length) throws IOException {
		if (position < 0L || length < 0L) {
			throw new IllegalArgumentException("Position and length must be non-negative");
		}
		if (length == 0L) {
			return new ByteArrayInputStream(new byte[0]);
		}
		final long alignedPosition = cryptoIo.alignedPosition(position);
		final long cipherPosition = cryptoIo.cipherOffset(alignedPosition);
		final long cipherLength = (position - alignedPosition) + length;
		return cryptoIo.decrypt(storageBlobContainer.readBlob(blobName, cipherPosition, cipherLength), readIv(blobName),
				position);
	}

	private byte[] readIv(final String blobName) throws IOException {
		try {
			return ivCache.computeIfAbsent(ivCacheKey(blobName), key -> loadIv(blobName));
		} catch (final ExecutionException e) {
			throw new IOException("Couldn't read the encryption IV of " + blobName, e.getCause());
		}
	}

	private byte[] loadIv(final String blobName) throws IOException {
		try (InputStream in = storageBlobContainer.readBlob(blobName, 0L, CryptoIO.GCM_IV_LENGTH)) {
			final byte[] iv = in.readNBytes(CryptoIO.GCM_IV_LENGTH);
			if (iv.length != CryptoIO.GCM_IV_LENGTH) {
				throw new IOException("Blob " + blobName + " is too short to hold an encryption IV");
			}
			return iv;
		}
	}

	private String ivCacheKey(final String blobName) {
		return path().buildAsString() + blobName;
	}

	// A rewritten blob gets a fresh random IV, so a stale cached one would
	// decrypt its ranges into silent garbage. Every path that can replace or
	// drop a blob forgets what it knows about it first.
	private void invalidateIv(final String blobName) {
		ivCache.invalidate(ivCacheKey(blobName));
	}

	@Override
	public void writeBlob(final String blobName, final InputStream inputStream, final long blobSize,
			final boolean failIfAlreadyExists) throws IOException {
		invalidateIv(blobName);
		storageBlobContainer.writeBlob(blobName, cryptoIo.encrypt(inputStream), cryptoIo.encryptedStreamSize(blobSize),
				failIfAlreadyExists);
	}

	@Override
	public void writeBlobAtomic(final String blobName, final InputStream inputStream, final long blobSize,
			final boolean failIfAlreadyExists) throws IOException {
		invalidateIv(blobName);
		storageBlobContainer.writeBlobAtomic(blobName, cryptoIo.encrypt(inputStream),
				cryptoIo.encryptedStreamSize(blobSize), failIfAlreadyExists);
	}

	// From 3.5.0 BlobStoreRepository writes shard parts through the metadata-aware
	// overloads. BlobContainer only supplies them as defaults that throw
	// UnsupportedOperationException, so without these three every snapshot comes
	// back PARTIAL with "writeBlobWithMetadata is not implemented yet". Blob
	// metadata is server-side and stays in clear; only the payload is encrypted.

	@Override
	public void writeBlobWithMetadata(final String blobName, final InputStream inputStream, final long blobSize,
			final boolean failIfAlreadyExists, final Map<String, String> metadata) throws IOException {
		invalidateIv(blobName);
		storageBlobContainer.writeBlobWithMetadata(blobName, cryptoIo.encrypt(inputStream),
				cryptoIo.encryptedStreamSize(blobSize), failIfAlreadyExists, metadata);
	}

	@Override
	public void writeBlobAtomicWithMetadata(final String blobName, final InputStream inputStream,
			final Map<String, String> metadata, final long blobSize, final boolean failIfAlreadyExists)
			throws IOException {
		invalidateIv(blobName);
		storageBlobContainer.writeBlobAtomicWithMetadata(blobName, cryptoIo.encrypt(inputStream), metadata,
				cryptoIo.encryptedStreamSize(blobSize), failIfAlreadyExists);
	}

	@Override
	public InputStreamWithMetadata readBlobWithMetadata(final String blobName) throws IOException {
		final InputStreamWithMetadata blob = storageBlobContainer.readBlobWithMetadata(blobName);
		return new InputStreamWithMetadata(cryptoIo.decrypt(blob.getInputStream()), blob.getMetadata());
	}

	@Override
	public DeleteResult delete() throws IOException {
		// The cache is shared by the whole repository and can't be invalidated by
		// path prefix, so a container-wide delete drops all of it. That costs a
		// few IV reads on a snapshot deletion, which is rare.
		ivCache.invalidateAll();
		return storageBlobContainer.delete();
	}

	@Override
	public void deleteBlobsIgnoringIfNotExists(final List<String> list) throws IOException {
		list.forEach(this::invalidateIv);
		storageBlobContainer.deleteBlobsIgnoringIfNotExists(list);
	}

	@Override
	public Map<String, BlobContainer> children() throws IOException {
		return storageBlobContainer.children();
	}

	@Override
	public Map<String, BlobMetadata> listBlobs() throws IOException {
		return storageBlobContainer.listBlobs();
	}

	@Override
	public Map<String, BlobMetadata> listBlobsByPrefix(final String prefix) throws IOException {
		return storageBlobContainer.listBlobsByPrefix(prefix);
	}

}
