package org.example;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;

public class CreateP12FromCrtKey {

    // 🔐 TODO: put here the password for your .key file
    private static final String KEY_PASSWORD = "!2B6x-sfyZh729Y";

    public static void main(String[] args) throws Exception {
        File certFile = new File("ksef.crt");
        File keyFile = new File("ksef.key");

        if (!certFile.exists()) {
            throw new IllegalStateException("Certificate file not found: " + certFile.getAbsolutePath());
        }
        if (!keyFile.exists()) {
            throw new IllegalStateException("Key file not found: " + keyFile.getAbsolutePath());
        }

        File p12Out = new File("ksef-client.p12");
        String p12Password = "changeit"; // TODO: change to password you want for the .p12

        Security.addProvider(new BouncyCastleProvider());

        X509Certificate certificate = loadCertificate(certFile);
        PrivateKey privateKey = loadPrivateKey(keyFile);

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(
                "ksef-cert",
                privateKey,
                p12Password.toCharArray(),
                new java.security.cert.Certificate[]{certificate}
        );

        try (FileOutputStream fos = new FileOutputStream(p12Out)) {
            ks.store(fos, p12Password.toCharArray());
        }

        System.out.println("Created P12: " + p12Out.getAbsolutePath());
    }

    private static X509Certificate loadCertificate(File file) throws Exception {
        try (PEMParser pemParser = new PEMParser(new FileReader(file))) {
            Object obj = pemParser.readObject();
            if (!(obj instanceof X509CertificateHolder holder)) {
                throw new IllegalArgumentException("File does not contain an X509 certificate: " + file);
            }
            return new JcaX509CertificateConverter()
                    .setProvider("BC")
                    .getCertificate(holder);
        }
    }

    private static PrivateKey loadPrivateKey(File file) throws Exception {
        // 1) Try PEM with PEMParser
        try (PEMParser pemParser = new PEMParser(new FileReader(file))) {
            Object obj = pemParser.readObject();
            if (obj != null) {
                JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");

                if (obj instanceof PEMKeyPair pemKeyPair) {
                    // "BEGIN RSA PRIVATE KEY" / "BEGIN PRIVATE KEY"
                    return converter.getKeyPair(pemKeyPair).getPrivate();

                } else if (obj instanceof PrivateKeyInfo privateKeyInfo) {
                    // unencrypted PKCS#8 in PEM
                    return converter.getPrivateKey(privateKeyInfo);

                } else if (obj instanceof PKCS8EncryptedPrivateKeyInfo encInfo) {
                    // 🔐 encrypted PKCS#8 (your current case)
                    char[] passwordChars = KEY_PASSWORD.toCharArray();
                    InputDecryptorProvider decProv =
                            new JceOpenSSLPKCS8DecryptorProviderBuilder()
                                    .build(passwordChars);

                    PrivateKeyInfo decryptedKeyInfo =
                            encInfo.decryptPrivateKeyInfo(decProv);

                    return converter.getPrivateKey(decryptedKeyInfo);
                } else {
                    System.out.println("PEMParser returned unsupported type: " + obj.getClass());
                }
            } else {
                System.out.println("PEMParser returned null, trying DER/PKCS#8 bytes...");
            }
        }

        // 2) Fallback: assume raw DER PKCS#8 (unencrypted)
        byte[] keyBytes = Files.readAllBytes(file.toPath());
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(keySpec);
    }
}

