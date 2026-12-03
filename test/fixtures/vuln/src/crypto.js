const crypto = require('crypto');
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const dh = crypto.createDiffieHellman(2048);
const ecdh = crypto.createECDH('prime256v1');
const sign = crypto.createSign('SHA256'); // ecdsa key
const kp = crypto.generateKeyPairSync('x25519');
const ed = crypto.generateKeyPairSync('ed25519');
const h = crypto.createHash('md5');
const c = crypto.createCipheriv('aes-128-gcm', k, iv);
jwt.sign(payload, key, { algorithm: 'RS256' });
const EC = require('elliptic');
