/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted.security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.BeforeClass;
import org.opensearch.test.OpenSearchTestCase;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;

public class CryptoIOTests extends OpenSearchTestCase {

	private static final int MAX_BYES_SIZE = 18_192;

	private static final int RANDOM_RANGES = 200;

	private final Provider securityProvider = new BouncyCastleProvider();

	private final EncryptionData encData = new EncryptionDataGenerator(securityProvider).generate();

	@BeforeClass
	static void setupProvider() {
		Security.addProvider(new BouncyCastleProvider());
	}

	public void testEncryptAndDecrypt() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(randomInt(MAX_BYES_SIZE));

		try (InputStream encIn = cryptoIo.encrypt(new ByteArrayInputStream(sequence))) {
			final byte[] encrypted = encIn.readAllBytes();
			try (InputStream decIn = cryptoIo.decrypt(new ByteArrayInputStream(encrypted))) {
				assertArrayEquals(sequence, decIn.readAllBytes());
			}
		}

	}

	public void testEncryptedStreamSize() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(randomInt(MAX_BYES_SIZE));

		try (InputStream encIn = cryptoIo.encrypt(new ByteArrayInputStream(sequence))) {
			final byte[] encrypted = encIn.readAllBytes();
			assertEquals(encrypted.length, cryptoIo.encryptedStreamSize(sequence.length));
		}
	}

	public void testDecryptRangeMatchesFullDecrypt() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(randomIntBetween(1, MAX_BYES_SIZE));
		final byte[] encrypted = encrypt(cryptoIo, sequence);

		for (int i = 0; i < RANDOM_RANGES; i++) {
			final int position = randomIntBetween(0, sequence.length - 1);
			final int length = randomIntBetween(1, sequence.length - position);
			assertRangeMatches(cryptoIo, sequence, encrypted, position, length);
		}
	}

	public void testDecryptRangeAtBlockBoundaries() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(MAX_BYES_SIZE);
		final byte[] encrypted = encrypt(cryptoIo, sequence);

		final int block = CryptoIO.GCM_AES_BLOCK_LENGTH;
		for (final int position : new int[]{0, 1, block - 1, block, block + 1, sequence.length - 1}) {
			for (final int length : new int[]{1, block}) {
				assertRangeMatches(cryptoIo, sequence, encrypted, position,
						Math.min(length, sequence.length - position));
			}
		}
	}

	public void testDecryptFullRangeEqualsDecrypt() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(randomIntBetween(1, MAX_BYES_SIZE));
		final byte[] encrypted = encrypt(cryptoIo, sequence);

		assertRangeMatches(cryptoIo, sequence, encrypted, 0, sequence.length);
	}

	// Range reads derive the AES counter from offsets inside
	// [IV][ciphertext][tag], so they only stay correct as long as that layout
	// holds. Pinning it against the literal constants catches a format drift
	// that would silently make every snapshot already in storage unreadable.
	public void testEncryptedFormatUnchanged() throws IOException {
		final CryptoIO cryptoIo = new CryptoIO(encData, securityProvider);
		final byte[] sequence = randomByteArrayOfLength(randomInt(MAX_BYES_SIZE));

		assertEquals(sequence.length + CryptoIO.GCM_IV_LENGTH + CryptoIO.GCM_TAG_LENGTH,
				encrypt(cryptoIo, sequence).length);
	}

	private byte[] encrypt(final CryptoIO cryptoIo, final byte[] sequence) throws IOException {
		try (InputStream encIn = cryptoIo.encrypt(new ByteArrayInputStream(sequence))) {
			return encIn.readAllBytes();
		}
	}

	private void assertRangeMatches(final CryptoIO cryptoIo, final byte[] sequence, final byte[] encrypted,
			final int position, final int length) throws IOException {
		assertArrayEquals("range [" + position + ", " + (position + length) + ")",
				Arrays.copyOfRange(sequence, position, position + length),
				decryptRange(cryptoIo, encrypted, position, length));
	}

	/**
	 * Replays what EncryptedBlobContainer#readBlob(String, long, long) does: slice
	 * the encrypted blob the way a ranged GET would, then hand that slice to the
	 * range aware decrypt.
	 */
	private byte[] decryptRange(final CryptoIO cryptoIo, final byte[] encrypted, final int position, final int length)
			throws IOException {
		final byte[] iv = Arrays.copyOf(encrypted, CryptoIO.GCM_IV_LENGTH);
		final int alignedPosition = (int) cryptoIo.alignedPosition(position);
		final int cipherPosition = (int) cryptoIo.cipherOffset(alignedPosition);
		final int cipherLength = (position - alignedPosition) + length;
		final byte[] slice = Arrays.copyOfRange(encrypted, cipherPosition, cipherPosition + cipherLength);

		try (InputStream in = cryptoIo.decrypt(new ByteArrayInputStream(slice), iv, position)) {
			return in.readNBytes(length);
		}
	}

}
