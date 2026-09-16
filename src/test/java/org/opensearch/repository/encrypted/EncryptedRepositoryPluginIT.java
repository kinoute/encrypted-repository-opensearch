/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.repository.encrypted;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.BeforeClass;
import org.opensearch.common.blobstore.BlobContainer;
import org.opensearch.common.blobstore.BlobPath;
import org.opensearch.common.settings.MockSecureSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.plugins.Plugin;
import org.opensearch.repositories.RepositoriesService;
import org.opensearch.repositories.RepositoryException;
import org.opensearch.repositories.blobstore.BlobStoreRepository;
import org.opensearch.repository.encrypted.security.CryptoIO;
import org.opensearch.test.OpenSearchIntegTestCase;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;

import static org.opensearch.repository.encrypted.RsaKeyAwareTest.readPemContent;
import static org.opensearch.repository.encrypted.RsaKeyAwareTest.writePemFile;

@ThreadLeakScope(ThreadLeakScope.Scope.SUITE)
@OpenSearchIntegTestCase.ClusterScope(scope = OpenSearchIntegTestCase.Scope.SUITE)
public class EncryptedRepositoryPluginIT extends OpenSearchIntegTestCase {

	static final Logger LOGGER = LogManager.getLogger(EncryptedRepositoryPluginIT.class);

	static final int BLOB_SIZE = 8_192;

	static final int MAX_RANGE_LENGTH = 1_024;

	static Path publicKeyPem;

	static Path privateKeyPem;

	@BeforeClass
	public static void setupKeys() throws Exception {
		LOGGER.info("Create RSA Keys");
		Permissions.doPrivileged(() -> {
			try {
				final Provider securityProvider = new BouncyCastleProvider();
				LOGGER.info("Create RSA Keys");
				final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA", securityProvider);
				keyPairGenerator.initialize(2048, new SecureRandom());
				final KeyPair rsaKeyPair = keyPairGenerator.generateKeyPair();
				final Path keysPath = createTempDir("keys-").toAbsolutePath();
				publicKeyPem = keysPath.resolve("test_public.pem");
				privateKeyPem = keysPath.resolve("test_private.pem");

				writePemFile(publicKeyPem, new X509EncodedKeySpec(rsaKeyPair.getPublic().getEncoded()));
				writePemFile(privateKeyPem, new PKCS8EncodedKeySpec(rsaKeyPair.getPrivate().getEncoded()));
			} catch (NoSuchAlgorithmException e) {
				throw new RuntimeException(e);
			}
		});
	}

	@Override
	protected Collection<Class<? extends Plugin>> nodePlugins() {
		return Collections.singletonList(EncryptedRepositoryPlugin.class);
	}

	@Override
	protected boolean ignoreExternalCluster() {
		return true;
	}

	@Override
	protected Settings nodeSettings(int nodeOrdinal) {
		final Settings.Builder builder = Settings.builder();
		try {
			final MockSecureSettings secureSettings = new MockSecureSettings();

			secureSettings.setFile(
					EncryptedRepositorySettings.FS_PUBLIC_KEY.getConcreteSettingForNamespace("default").getKey(),
					readPemContent(publicKeyPem));
			secureSettings.setFile(
					EncryptedRepositorySettings.FS_PRIVATE_KEY.getConcreteSettingForNamespace("default").getKey(),
					readPemContent(privateKeyPem));
			builder.setSecureSettings(secureSettings);
		} catch (IOException e) {
			throw new RuntimeException(e);
		}
		return builder.put(super.nodeSettings(nodeOrdinal)).build();
	}

	public void testFailsIfNoStorageTypeDefines() throws IOException {
		final RepositoryException exception = expectThrows(RepositoryException.class, () -> client().admin().cluster()
				.preparePutRepository("enc-repo-no-storage-type").setType(EncryptedRepository.REPOSITORY_TYPE).get());
		assertEquals("[enc-repo-no-storage-type] failed to create repository", exception.getMessage());
		assertEquals("Setting storage_type hasn't been set. Supported are: [azure, fs, gcs, s3]",
				exception.getCause().getMessage());
	}

	public void testFailsIfNonExistingStorageType() throws IOException {
		final RepositoryException exception = expectThrows(RepositoryException.class,
				() -> client().admin().cluster().preparePutRepository("enc-repo-wrong-storage-type")
						.setType(EncryptedRepository.REPOSITORY_TYPE)
						.setSettings(Settings.builder().put("storage_type", "aa")).get());
		assertEquals("[enc-repo-wrong-storage-type] failed to create repository", exception.getMessage());
		assertEquals("Unsupported storage type aa for storage_type. Supported are: [azure, fs, gcs, s3]",
				exception.getCause().getMessage());
	}

	public void testCreateRepository() throws IOException {
		assertTrue(client().admin().cluster().preparePutRepository("enc-repo")
				.setType(EncryptedRepository.REPOSITORY_TYPE).setSettings(Settings.builder()
						.put(EncryptedRepositoryPlugin.STORAGE_TYPE_SETTING.getKey(), "fs").put("location", "fs-data"))
				.execute().actionGet().isAcknowledged());
	}

	// Ranged reads are what a searchable snapshot asks the repository for.
	// CryptoIOTests covers the counter arithmetic; this covers the wiring
	// around it, where the container has to translate a plaintext range into
	// the ciphertext range it asks the delegate for.
	public void testReadBlobRange() throws IOException {
		assertTrue(client().admin().cluster().preparePutRepository("enc-repo-range")
				.setType(EncryptedRepository.REPOSITORY_TYPE)
				.setSettings(Settings.builder().put(EncryptedRepositoryPlugin.STORAGE_TYPE_SETTING.getKey(), "fs")
						.put("location", "fs-range-data"))
				.execute().actionGet().isAcknowledged());

		final BlobStoreRepository repository = (BlobStoreRepository) internalCluster()
				.getCurrentClusterManagerNodeInstance(RepositoriesService.class).repository("enc-repo-range");
		final BlobContainer blobContainer = repository.blobStore().blobContainer(BlobPath.cleanPath().add("range"));

		final byte[] sequence = randomByteArrayOfLength(BLOB_SIZE);
		blobContainer.writeBlob("blob", new ByteArrayInputStream(sequence), sequence.length, true);

		final int block = CryptoIO.GCM_AES_BLOCK_LENGTH;
		for (final int position : new int[]{0, 1, block - 1, block, BLOB_SIZE / 2, BLOB_SIZE - 1}) {
			final int length = Math.min(randomIntBetween(1, MAX_RANGE_LENGTH), sequence.length - position);
			try (InputStream in = blobContainer.readBlob("blob", position, length)) {
				assertArrayEquals("range [" + position + ", " + (position + length) + ")",
						Arrays.copyOfRange(sequence, position, position + length), in.readNBytes(length));
			}
		}
	}

}
