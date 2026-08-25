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
import org.opensearch.repository.encrypted.security.CryptoIO;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Map;

final class EncryptedBlobContainer extends AbstractBlobContainer {

	private final BlobContainer storageBlobContainer;

	private final CryptoIO cryptoIo;

	EncryptedBlobContainer(final BlobPath path, final CryptoIO cryptoIo, final BlobContainer storageBlobContainer) {
		super(path);
		this.storageBlobContainer = storageBlobContainer;
		this.cryptoIo = cryptoIo;
	}

	@Override
	public boolean blobExists(final String s) throws IOException {
		return storageBlobContainer.blobExists(s);
	}

	@Override
	public InputStream readBlob(final String s) throws IOException {
		return cryptoIo.decrypt(storageBlobContainer.readBlob(s));
	}

	@Override
	public InputStream readBlob(final String path, final long position, final long length) throws IOException {
		throw new UnsupportedOperationException("readBlob hasn't been implemented");
	}

	@Override
	public void writeBlob(final String blobName, final InputStream inputStream, final long blobSize,
			final boolean failIfAlreadyExists) throws IOException {
		storageBlobContainer.writeBlob(blobName, cryptoIo.encrypt(inputStream), cryptoIo.encryptedStreamSize(blobSize),
				failIfAlreadyExists);
	}

	@Override
	public void writeBlobAtomic(final String blobName, final InputStream inputStream, final long blobSize,
			final boolean failIfAlreadyExists) throws IOException {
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
		storageBlobContainer.writeBlobWithMetadata(blobName, cryptoIo.encrypt(inputStream),
				cryptoIo.encryptedStreamSize(blobSize), failIfAlreadyExists, metadata);
	}

	@Override
	public void writeBlobAtomicWithMetadata(final String blobName, final InputStream inputStream,
			final Map<String, String> metadata, final long blobSize, final boolean failIfAlreadyExists)
			throws IOException {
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
		return storageBlobContainer.delete();
	}

	@Override
	public void deleteBlobsIgnoringIfNotExists(final List<String> list) throws IOException {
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
