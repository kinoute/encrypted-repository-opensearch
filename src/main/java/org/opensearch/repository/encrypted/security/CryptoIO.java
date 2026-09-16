/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted.security;

import org.opensearch.repository.encrypted.Permissions;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.ByteBuffer;
import java.security.Provider;
import java.security.SecureRandom;

public class CryptoIO implements Encryptor, Decryptor {

	public static final int BUFFER_SIZE = 128 * 1024; // 128KB default mark/reset buffer size

	public static final int GCM_TAG_LENGTH = 16;

	public static final int GCM_ENCRYPTED_BLOCK_LENGTH = 128;

	public static final int GCM_IV_LENGTH = 12;

	public static final int GCM_AES_BLOCK_LENGTH = 16;

	public static final int GCM_FIRST_DATA_COUNTER = 2;

	public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";

	public static final String RANGE_CIPHER_TRANSFORMATION = "AES/CTR/NoPadding";

	private final SecretKey secretKey;

	private final byte[] aad;

	private final SecureRandom secureRandom;

	private final Provider securityProvider;

	public CryptoIO(final EncryptionData encryptionData, final Provider securityProvider) {
		this.secretKey = encryptionData.encryptionKey();
		this.aad = encryptionData.aad();
		this.secureRandom = new SecureRandom();
		this.securityProvider = securityProvider;
	}

	public InputStream encrypt(final InputStream in) throws IOException {
		return Permissions.doPrivileged(() -> {
			final byte[] iv = new byte[GCM_IV_LENGTH];
			secureRandom.nextBytes(iv);
			final Cipher cipher = createEncryptingCipher(secretKey,
					new GCMParameterSpec(GCM_ENCRYPTED_BLOCK_LENGTH, iv), CIPHER_TRANSFORMATION, securityProvider);
			cipher.updateAAD(aad);
			return new BufferedInputStream(
					new SequenceInputStream(new ByteArrayInputStream(iv), new CipherInputStream(in, cipher)),
					BUFFER_SIZE);
		});
	}

	public InputStream decrypt(final InputStream in) throws IOException {
		return Permissions.doPrivileged(() -> {
			final Cipher cipher = createDecryptingCipher(secretKey,
					new GCMParameterSpec(GCM_ENCRYPTED_BLOCK_LENGTH, in.readNBytes(GCM_IV_LENGTH)),
					CIPHER_TRANSFORMATION, securityProvider);
			cipher.updateAAD(aad);
			return new BufferedInputStream(new CipherInputStream(in, cipher), BUFFER_SIZE);
		});
	}

	// AES-GCM is AES-CTR plus an authentication tag, so its keystream is
	// addressable: with a 96 bit IV the counter block J0 is IV || 1, that one
	// is reserved for the tag, and the plaintext block of index i is masked
	// with IV || (2 + i). Replaying that counter block in plain CTR mode
	// reproduces exactly the keystream GCM used, which is how a blob already
	// sitting in S3 can be read at an arbitrary offset without rewriting it.
	//
	// The counter cannot overflow its 32 bits: GCM caps a message at 64GiB,
	// i.e. fewer than 2^32 blocks, and chunk_size caps a blob part below that.
	//
	// What is lost is authentication. The tag covers the whole message, so it
	// is unverifiable on a partial read: a range read gives confidentiality,
	// not integrity. decrypt(InputStream) stays the authenticated path, and is
	// what restores and metadata reads keep going through.

	/**
	 * Decrypts {@code length} bytes of an encrypted blob starting at plaintext
	 * {@code position}, given the blob's IV and a stream positioned at
	 * {@link #cipherOffset(long)} of {@link #alignedPosition(long)}.
	 *
	 * @param in
	 *            ciphertext starting at the AES block {@code position} falls into
	 * @param iv
	 *            the {@value #GCM_IV_LENGTH} byte IV prefixing the encrypted blob
	 * @param position
	 *            the plaintext position the returned stream starts at
	 * @return the decrypted, unauthenticated plaintext from {@code position}
	 *         onwards
	 */
	public InputStream decrypt(final InputStream in, final byte[] iv, final long position) throws IOException {
		if (iv.length != GCM_IV_LENGTH) {
			throw new IllegalArgumentException("iv must be " + GCM_IV_LENGTH + " bytes long");
		}
		return Permissions.doPrivileged(() -> {
			final Cipher cipher = createDecryptingCipher(secretKey, new IvParameterSpec(counterBlock(iv, position)),
					RANGE_CIPHER_TRANSFORMATION, securityProvider);
			final InputStream decrypted = new BufferedInputStream(new CipherInputStream(in, cipher), BUFFER_SIZE);
			decrypted.skipNBytes(position - alignedPosition(position));
			return decrypted;
		});
	}

	/**
	 * Rounds a plaintext position down to the start of the AES block it belongs to,
	 * which is the finest granularity the keystream can be resumed at.
	 */
	public long alignedPosition(final long position) {
		return (position / GCM_AES_BLOCK_LENGTH) * GCM_AES_BLOCK_LENGTH;
	}

	/**
	 * Translates an aligned plaintext position into its offset in the encrypted
	 * blob, which is shifted by the IV the blob is prefixed with.
	 */
	public long cipherOffset(final long alignedPosition) {
		return GCM_IV_LENGTH + alignedPosition;
	}

	public long encryptedStreamSize(final long originSize) {
		return originSize + GCM_TAG_LENGTH + GCM_IV_LENGTH;
	}

	private byte[] counterBlock(final byte[] iv, final long position) {
		final long blockIndex = position / GCM_AES_BLOCK_LENGTH;
		return ByteBuffer.allocate(GCM_AES_BLOCK_LENGTH).put(iv).putInt((int) (GCM_FIRST_DATA_COUNTER + blockIndex))
				.array();
	}

}
