// Post-quantum: ML-KEM-768 and ML-DSA-65, hybrid X25519MLKEM768
const { publicKey } = crypto.generateKeyPairSync('ml-dsa-65');
const kem = crypto.generateKeyPairSync('ml-kem-768');
const groups = ['X25519MLKEM768', 'SecP256r1MLKEM768'];
const h = crypto.createHash('sha256');
const c = crypto.createCipheriv('aes-256-gcm', k, iv);
const parsable = 'parsable versa'; const address = 'transaction'; const desired = 1; const ides = 2;
const tlsMin = 'TLSv1.3'; const slh = 'SLH-DSA-SHA2-128s'; const mldsa = 'ML-DSA'; const pdsa = ml_dsa;
const shaw = 'sha256'; const md5sum = undefined; const p2560 = 'P2560';
