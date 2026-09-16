/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Before;
import org.opensearch.common.blobstore.BlobContainer;
import org.opensearch.common.blobstore.BlobPath;
import org.opensearch.common.blobstore.BlobStore;
import org.opensearch.repository.encrypted.security.CryptoIO;
import org.opensearch.repository.encrypted.security.EncryptionDataGenerator;
import org.opensearch.test.OpenSearchTestCase;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.Provider;
import java.util.Arrays;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class EncryptedBlobStoreTests extends OpenSearchTestCase {

	private static final String BLOB_NAME = "blob";

	private static final int BLOB_SIZE = 1_024;

	private static final int RANGE_LENGTH = 32;

	private final Provider securityProvider = new BouncyCastleProvider();

	private final BlobContainer storageBlobContainer = mock(BlobContainer.class);

	private BlobContainer encryptedBlobContainer;

	private byte[] storedBlob;

	@Before
	public void setupStorageBlobContainer() throws IOException {
		final BlobStore storageBlobStore = mock(BlobStore.class);
		when(storageBlobStore.blobContainer(any())).thenReturn(storageBlobContainer);

		doAnswer(invocation -> {
			storedBlob = ((InputStream) invocation.getArgument(1)).readAllBytes();
			return null;
		}).when(storageBlobContainer).writeBlob(eq(BLOB_NAME), any(), anyLong(), anyBoolean());

		when(storageBlobContainer.readBlob(eq(BLOB_NAME), anyLong(), anyLong())).thenAnswer(invocation -> {
			final int position = Math.toIntExact(invocation.getArgument(1));
			final int length = Math.toIntExact(invocation.getArgument(2));
			return new ByteArrayInputStream(Arrays.copyOfRange(storedBlob, position, position + length));
		});

		final CryptoIO cryptoIo = new CryptoIO(new EncryptionDataGenerator(securityProvider).generate(),
				securityProvider);
		encryptedBlobContainer = new EncryptedBlobStore(storageBlobStore, cryptoIo)
				.blobContainer(BlobPath.cleanPath().add("shard"));
	}

	public void testIvIsReadOncePerBlob() throws IOException {
		final byte[] sequence = writeBlob();

		assertRange(sequence, 0);
		assertRange(sequence, RANGE_LENGTH * 2);
		assertRange(sequence, BLOB_SIZE - RANGE_LENGTH);

		verify(storageBlobContainer, times(1)).readBlob(BLOB_NAME, 0L, CryptoIO.GCM_IV_LENGTH);
	}

	// A second write means a second random IV. Serving ranges with the IV
	// cached from the first write would decrypt into garbage rather than fail,
	// so the assertion on the plaintext matters as much as the call count.
	public void testRewritingABlobDropsItsCachedIv() throws IOException {
		assertRange(writeBlob(), 0);
		assertRange(writeBlob(), 0);

		verify(storageBlobContainer, times(2)).readBlob(BLOB_NAME, 0L, CryptoIO.GCM_IV_LENGTH);
	}

	private byte[] writeBlob() throws IOException {
		final byte[] sequence = randomByteArrayOfLength(BLOB_SIZE);
		encryptedBlobContainer.writeBlob(BLOB_NAME, new ByteArrayInputStream(sequence), sequence.length, false);
		return sequence;
	}

	private void assertRange(final byte[] sequence, final int position) throws IOException {
		try (InputStream in = encryptedBlobContainer.readBlob(BLOB_NAME, position, RANGE_LENGTH)) {
			assertArrayEquals(Arrays.copyOfRange(sequence, position, position + RANGE_LENGTH),
					in.readNBytes(RANGE_LENGTH));
		}
	}

}
