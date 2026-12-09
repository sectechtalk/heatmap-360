// Certificate credential for Entra sign-in when HeatMap 360 runs on-prem (no Azure managed identity there).
// The app registration holds only the PUBLIC certificate. The private key stays in one PEM file on the container host,
// mounted read-only into the container (HM360_CLIENT_CERT_FILE). The key is read once at start and never logged.
// The PEM file holds the certificate ("BEGIN CERTIFICATE") and its unencrypted private key ("BEGIN PRIVATE KEY" or
// "BEGIN RSA PRIVATE KEY"); a separate key file can be given with HM360_CLIENT_KEY_FILE.
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';

const CERT_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/;
const KEY_BLOCK = /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC )?PRIVATE KEY-----/;

// Returns the msal-node clientCertificate settings, or throws with a message that never contains key material.
export function loadClientCertificate({ certFile, keyFile = '', read = f => readFileSync(f, 'utf8'), now = () => Date.now() }) {
  const certText = read(certFile);
  const keyText = keyFile ? read(keyFile) : certText;
  const certPem = certText.match(CERT_BLOCK)?.[0];
  const keyPem = keyText.match(KEY_BLOCK)?.[0];
  if (!certPem) throw new Error('HM360_CLIENT_CERT_FILE has no certificate (BEGIN CERTIFICATE block).');
  if (!keyPem) throw new Error('No unencrypted private key found (BEGIN PRIVATE KEY block). See docs/DEPLOY-ONPREM.md step 6.');
  const cert = new X509Certificate(certPem);
  let key;
  try { key = createPrivateKey(keyPem); } catch { throw new Error('The private key could not be read (it must not be password protected).'); }
  if (!cert.checkPrivateKey(key)) throw new Error('The private key does not belong to the certificate.');
  if (Date.parse(cert.validTo) < now()) throw new Error(`The sign-in certificate expired on ${cert.validTo}. Renew it (docs/DEPLOY-ONPREM.md, Renewals).`);
  if (key.asymmetricKeyType !== 'rsa') throw new Error('The sign-in certificate must use an RSA key (Entra signs client assertions with RS256/PS256).');
  return {
    thumbprintSha256: cert.fingerprint256.replace(/:/g, ''),
    privateKey: key.export({ type: 'pkcs8', format: 'pem' }).toString(),
    x5c: certPem,
    validTo: cert.validTo,
  };
}
