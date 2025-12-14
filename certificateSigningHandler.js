const forge = require("node-forge");
const AWS = require("aws-sdk");

const secretsManager = new AWS.SecretsManager();

exports.handler = async (event) => {
  // 1. Get CSR from request
  const csrPem = event.csr; // PEM string
  if (!csrPem) {
    throw new Error("CSR missing");
  }

  // 2. Load Intermediate CA private key
  const secret = await secretsManager
    .getSecretValue({ SecretId: "IntermediateCAKey" })
    .promise();

  const caPrivateKeyPem = secret.SecretString;
  const caPrivateKey = forge.pki.privateKeyFromPem(caPrivateKeyPem);

  // 3. Load Intermediate CA certificate
  const caCertPem = process.env.INTERMEDIATE_CA_CERT; // or Secrets Manager
  const caCert = forge.pki.certificateFromPem(caCertPem);

  // 4. Parse CSR
  const csr = forge.pki.certificationRequestFromPem(csrPem);
  if (!csr.verify()) {
    throw new Error("Invalid CSR");
  }

  // 5. Create device certificate
  const cert = forge.pki.createCertificate();
  cert.serialNumber = forge.util.bytesToHex(forge.random.getBytesSync(16));
  cert.publicKey = csr.publicKey;
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 3);

  cert.setSubject(csr.subject.attributes);
  cert.setIssuer(caCert.subject.attributes);

  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
    { name: "extKeyUsage", clientAuth: true },
  ]);

  // 6. Sign certificate
  cert.sign(caPrivateKey, forge.md.sha256.create());

  // 7. Return signed certificate
  return {
    deviceCertificate: forge.pki.certificateToPem(cert),
  };
};
