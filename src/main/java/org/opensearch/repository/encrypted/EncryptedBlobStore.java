/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted;

import org.opensearch.common.blobstore.BlobContainer;
import org.opensearch.common.blobstore.BlobPath;
import org.opensearch.common.blobstore.BlobStore;
import org.opensearch.common.cache.Cache;
import org.opensearch.common.cache.CacheBuilder;
import org.opensearch.repository.encrypted.security.CryptoIO;

import java.io.IOException;
import java.util.Map;

final class EncryptedBlobStore implements BlobStore {

	// Every ranged read needs the blob's IV, which costs a second GET of 12
	// bytes. A searchable snapshot re-reads the same part dozens of times, so
	// without a cache the request count against the storage backend doubles.
	// The cache is held here rather than per container so that it survives the
	// short-lived EncryptedBlobContainer instances blobContainer() hands out.
	static final int IV_CACHE_MAX_ENTRIES = 10_000;

	private final BlobPath storageBasePath;

	private final BlobStore storageBlobStore;

	private final CryptoIO cryptoIo;

	private final Cache<String, byte[]> ivCache;

	EncryptedBlobStore(final BlobStore storageBlobStore, final CryptoIO cryptoIo) {
		this.storageBasePath = BlobPath.cleanPath();
		this.storageBlobStore = storageBlobStore;
		this.cryptoIo = cryptoIo;
		this.ivCache = CacheBuilder.<String, byte[]>builder().setMaximumWeight(IV_CACHE_MAX_ENTRIES).build();
	}

	@Override
	public BlobContainer blobContainer(final BlobPath blobPath) {
		BlobPath storageBlobContainerPath = storageBasePath;
		for (final String s : blobPath) {
			storageBlobContainerPath = storageBlobContainerPath.add(s);
		}
		final BlobContainer storageBlobContainer = storageBlobStore.blobContainer(storageBlobContainerPath);
		return new EncryptedBlobContainer(blobPath, cryptoIo, storageBlobContainer, ivCache);
	}

	@Override
	public void close() throws IOException {
		ivCache.invalidateAll();
	}

	@Override
	public Map<String, Long> stats() {
		return storageBlobStore.stats();
	}

}
