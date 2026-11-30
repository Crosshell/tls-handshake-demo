import crypto from 'node:crypto';


export function generateRandomBytes(size = 32) {
    return crypto.randomBytes(size);
}


export function generateServerKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
}


export function encryptPremaster(premasterBuffer, publicKeyPem) {
    return crypto.publicEncrypt(
        {
            key: publicKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256',
        },
        premasterBuffer
    );
}


export function decryptPremaster(encryptedBuffer, privateKeyPem) {
    return crypto.privateDecrypt(
        {
            key: privateKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256',
        },
        encryptedBuffer
    );
}


export function deriveSessionKey(premasterSecret, clientRandom, serverRandom) {
    const salt = Buffer.concat([clientRandom, serverRandom]);
    const info = Buffer.from('tls-basic-handshake-session-key', 'utf8');

    const derivedKey = crypto.hkdfSync('sha256', premasterSecret, salt, info, 32);
    return Buffer.from(derivedKey);
}


export function encryptWithSessionKey(plaintext, sessionKey) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv);

    const encrypted = Buffer.concat([
        cipher.update(plaintext, 'utf8'),
        cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    return {
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex'),
        ciphertext: encrypted.toString('hex'),
    };
}


export function decryptWithSessionKey({ iv, authTag, ciphertext }, sessionKey) {
    const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        sessionKey,
        Buffer.from(iv, 'hex')
    );
    decipher.setAuthTag(Buffer.from(authTag, 'hex'));

    const decrypted = Buffer.concat([
        decipher.update(Buffer.from(ciphertext, 'hex')),
        decipher.final(),
    ]);

    return decrypted.toString('utf8');
}


export function sendMessage(socket, payloadObj) {
    const jsonBuffer = Buffer.from(JSON.stringify(payloadObj), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(jsonBuffer.length, 0);
    socket.write(Buffer.concat([header, jsonBuffer]));
}

export function attachMessageParser(socket, onMessage) {
    let buffer = Buffer.alloc(0);

    socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);

        while (buffer.length >= 4) {
            const messageLength = buffer.readUInt32BE(0);
            if (buffer.length < 4 + messageLength) break;

            const jsonBytes = buffer.subarray(4, 4 + messageLength);
            buffer = buffer.subarray(4 + messageLength);

            const parsed = JSON.parse(jsonBytes.toString('utf8'));
            onMessage(parsed);
        }
    });
}