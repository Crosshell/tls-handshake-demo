import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import {
    generateRandomBytes,
    generateServerKeyPair,
    decryptPremaster,
    deriveSessionKey,
    encryptWithSessionKey,
    decryptWithSessionKey,
    sendMessage,
    attachMessageParser,
} from './crypto-utils.js';

const PORT = 8443;

const { publicKey, privateKey } = generateServerKeyPair();
console.log('[Сервер] RSA-2048 ключі згенеровано.');

const server = net.createServer((socket) => {
    console.log(`\n[Сервер] Нове підключення від ${socket.remoteAddress}:${socket.remotePort}`);

    const session = {
        state: 'AWAITING_CLIENT_HELLO',
        clientRandom: null,
        serverRandom: null,
        sessionKey: null,
    };

    attachMessageParser(socket, (msg) => {
        try {
            switch (msg.type) {
                case 'CLIENT_HELLO': {
                    console.log(`[Крок 1] Отримано від клієнта: "${msg.greeting}"`);
                    console.log(`         clientRandom: ${msg.clientRandom}`);

                    session.clientRandom = Buffer.from(msg.clientRandom, 'hex');
                    session.serverRandom = generateRandomBytes(32);

                    console.log('[Крок 2] Відправляємо "привіт сервера", serverRandom та публічний ключ...');
                    sendMessage(socket, {
                        type: 'SERVER_HELLO',
                        greeting: 'привіт сервера',
                        serverRandom: session.serverRandom.toString('hex'),
                        publicKey,
                    });

                    session.state = 'AWAITING_PREMASTER';
                    break;
                }

                case 'CLIENT_KEY_EXCHANGE': {
                    if (session.state !== 'AWAITING_PREMASTER') {
                        throw new Error('Неочікуваний пакет CLIENT_KEY_EXCHANGE');
                    }

                    const encryptedPremaster = Buffer.from(msg.encryptedPremaster, 'base64');
                    const premasterSecret = decryptPremaster(encryptedPremaster, privateKey);
                    console.log(`[Крок 4] Premaster secret розшифровано (${premasterSecret.length} байт).`);

                    session.sessionKey = deriveSessionKey(
                        premasterSecret,
                        session.clientRandom,
                        session.serverRandom
                    );
                    console.log(`[Крок 5] Згенеровано сеансовий ключ: ${session.sessionKey.toString('hex')}`);

                    session.state = 'AWAITING_CLIENT_FINISHED';
                    break;
                }

                case 'FINISHED': {
                    if (session.state !== 'AWAITING_CLIENT_FINISHED') {
                        throw new Error('Неочікуваний пакет FINISHED');
                    }

                    const clientFinishedText = decryptWithSessionKey(msg.encrypted, session.sessionKey);
                    console.log(`[Крок 6] Клієнт надіслав (розшифровано): "${clientFinishedText}"`);

                    if (clientFinishedText !== 'готовий') {
                        throw new Error('Помилка перевірки повідомлення готовності клієнта!');
                    }

                    const serverFinishedEncrypted = encryptWithSessionKey('готовий', session.sessionKey);
                    sendMessage(socket, {
                        type: 'FINISHED',
                        encrypted: serverFinishedEncrypted,
                    });

                    session.state = 'ESTABLISHED';
                    console.log('[Крок 7] Рукостискання завершено! Канал захищено AES-256-GCM.\n');
                    break;
                }

                case 'SECURE_DATA': {
                    if (session.state !== 'ESTABLISHED') {
                        throw new Error('Спроба передачі даних до завершення рукостискання!');
                    }

                    console.log(`[Канал] Отримано шифротекст: ${msg.encrypted.ciphertext.slice(0, 48)}...`);
                    const decryptedJson = decryptWithSessionKey(msg.encrypted, session.sessionKey);
                    const dataPayload = JSON.parse(decryptedJson);

                    if (dataPayload.kind === 'CHAT') {
                        console.log(`[Чат від клієнта]: ${dataPayload.text}`);

                        const reply = encryptWithSessionKey(
                            JSON.stringify({ kind: 'CHAT', text: `Сервер отримав: "${dataPayload.text}"` }),
                            session.sessionKey
                        );
                        sendMessage(socket, { type: 'SECURE_DATA', encrypted: reply });
                    }

                    if (dataPayload.kind === 'FILE') {
                        const outPath = path.resolve(`received_${dataPayload.filename}`);
                        fs.writeFileSync(outPath, dataPayload.content, 'utf8');
                        console.log(`[Файл] Збережено розшифрований файл: ${outPath}`);

                        const reply = encryptWithSessionKey(
                            JSON.stringify({
                                kind: 'CHAT',
                                text: `Файл "${dataPayload.filename}" успішно прийнято та збережено на сервері.`,
                            }),
                            session.sessionKey
                        );
                        sendMessage(socket, { type: 'SECURE_DATA', encrypted: reply });
                    }
                    break;
                }

                default:
                    console.warn('[Сервер] Невідомий тип повідомлення:', msg.type);
            }
        } catch (err) {
            console.error('[Сервер] Помилка протоколу:', err.message);
            socket.destroy();
        }
    });

    socket.on('close', () => {
        console.log('[Сервер] З’єднання закрито.');
    });
});

server.listen(PORT, () => {
    console.log(`[Сервер] Слухає порт ${PORT}...`);
});