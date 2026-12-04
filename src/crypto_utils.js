const crypto = require('crypto');

/**
 * Генерація випадкового рядка для привітання ClientHello / ServerHello (32 байти = 256 біт)
 */
function generateHelloRandom() {
    return crypto.randomBytes(32).toString('hex');
}

/**
 * Генерація асиметричної пари ключів сервера RSA-2048 (базовий варіант п. 2)
 */
function generateServerRsaKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}

/**
 * Генерація 48-байтного секрету premaster (відповідно до стандарту TLS 1.2)
 */
function generatePremasterSecret() {
    return crypto.randomBytes(48);
}

/**
 * Шифрування секрету premaster відкритим RSA-ключем сервера (RSA-OAEP-SHA256)
 */
function encryptPremaster(premasterBuffer, publicKeyPem) {
    const encrypted = crypto.publicEncrypt(
        {
            key: publicKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        premasterBuffer
    );
    return encrypted.toString('base64');
}

/**
 * Розшифрування секрету premaster закритим RSA-ключем сервера (RSA-OAEP-SHA256)
 */
function decryptPremaster(encryptedBase64, privateKeyPem) {
    const buffer = Buffer.from(encryptedBase64, 'base64');
    return crypto.privateDecrypt(
        {
            key: privateKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        buffer
    );
}

/**
 * Виведення симетричного ключа сеансу (32 байти для AES-256-GCM)
 * із clientRandom, serverRandom та секрету premaster за допомогою HKDF-SHA256
 */
function deriveSessionKey(premasterBuffer, clientRandomHex, serverRandomHex) {
    const salt = Buffer.concat([
        Buffer.from(clientRandomHex, 'hex'),
        Buffer.from(serverRandomHex, 'hex')
    ]);
    const info = Buffer.from('TLS-Handshake-RGR-SessionKey-AES256GCM', 'utf8');
    const derivedKey = crypto.hkdfSync('sha256', premasterBuffer, salt, info, 32);
    return Buffer.from(derivedKey);
}

/**
 * Автентифіковане симетричне шифрування даних сеансовим ключем (AES-256-GCM)
 */
function encryptWithSessionKey(plaintext, sessionKey) {
    const dataBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv);

    const encrypted = Buffer.concat([cipher.update(dataBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
        iv: iv.toString('base64'),
        ciphertext: encrypted.toString('base64'),
        authTag: authTag.toString('base64')
    };
}

/**
 * Розшифрування та перевірка цілісності пакету за допомогою сеансового ключа (AES-256-GCM)
 */
function decryptWithSessionKey(packet, sessionKey) {
    const iv = Buffer.from(packet.iv, 'base64');
    const ciphertext = Buffer.from(packet.ciphertext, 'base64');
    const authTag = Buffer.from(packet.authTag, 'base64');

    const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey, iv);
    decipher.setAuthTag(authTag);

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Обчислення контрольної суми SHA-256 (для звірки ключів та переданих файлів)
 */
function sha256Fingerprint(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    return crypto.createHash('sha256').update(buf).digest('hex');
}

module.exports = {
    generateHelloRandom,
    generateServerRsaKeyPair,
    generatePremasterSecret,
    encryptPremaster,
    decryptPremaster,
    deriveSessionKey,
    encryptWithSessionKey,
    decryptWithSessionKey,
    sha256Fingerprint
};
