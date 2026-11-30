import net from 'node:net';
import fs from 'node:fs';
import {
    generateRandomBytes,
    encryptPremaster,
    deriveSessionKey,
    encryptWithSessionKey,
    decryptWithSessionKey,
    sendMessage,
    attachMessageParser,
} from './crypto-utils.js';

const HOST = '127.0.0.1';
const PORT = 8443;

const clientState = {
    step: 'INIT',
    clientRandom: generateRandomBytes(32),
    serverRandom: null,
    sessionKey: null,
};

const socket = net.createConnection({ host: HOST, port: PORT }, () => {
    console.log(`[Клієнт] Підключено до ${HOST}:${PORT}`);

    console.log('[Крок 1] Надсилаємо "привіт" та clientRandom...');
    sendMessage(socket, {
        type: 'CLIENT_HELLO',
        greeting: 'привіт',
        clientRandom: clientState.clientRandom.toString('hex'),
    });
    clientState.step = 'AWAITING_SERVER_HELLO';
});

attachMessageParser(socket, async (msg) => {
    try {
        switch (msg.type) {
            case 'SERVER_HELLO': {
                console.log(`[Крок 2] Отримано від сервера: "${msg.greeting}"`);
                console.log(`         serverRandom: ${msg.serverRandom}`);
                clientState.serverRandom = Buffer.from(msg.serverRandom, 'hex');

                console.log('[Крок 3] Перевірка X.509 сертифіката в CA пропущена (базовий варіант).');

                const premasterSecret = generateRandomBytes(48);
                const encryptedPremaster = encryptPremaster(premasterSecret, msg.publicKey);

                console.log('[Крок 4] Premaster secret зашифровано публічним ключем сервера та відправлено.');
                sendMessage(socket, {
                    type: 'CLIENT_KEY_EXCHANGE',
                    encryptedPremaster: encryptedPremaster.toString('base64'),
                });

                clientState.sessionKey = deriveSessionKey(
                    premasterSecret,
                    clientState.clientRandom,
                    clientState.serverRandom
                );
                console.log(`[Крок 5] Згенеровано сеансовий ключ: ${clientState.sessionKey.toString('hex')}`);

                const encryptedFinished = encryptWithSessionKey('готовий', clientState.sessionKey);
                console.log('[Крок 6] Відправляємо зашифроване "готовий" на сервер...');
                sendMessage(socket, {
                    type: 'FINISHED',
                    encrypted: encryptedFinished,
                });

                clientState.step = 'AWAITING_SERVER_FINISHED';
                break;
            }

            case 'FINISHED': {
                const serverFinishedText = decryptWithSessionKey(msg.encrypted, clientState.sessionKey);
                console.log(`[Крок 6] Сервер відповів (розшифровано): "${serverFinishedText}"`);

                if (serverFinishedText !== 'готовий') {
                    throw new Error('Помилка перевірки повідомлення готовності сервера!');
                }

                clientState.step = 'ESTABLISHED';
                console.log('[Крок 7] TLS-рукостискання успішно завершено! Починаємо передачу даних.\n');

                await runSecureSessionDemo(socket, clientState.sessionKey);
                break;
            }

            case 'SECURE_DATA': {
                const decrypted = decryptWithSessionKey(msg.encrypted, clientState.sessionKey);
                const payload = JSON.parse(decrypted);
                console.log(`[Відповідь сервера (розшифровано)]: ${payload.text}`);
                break;
            }
        }
    } catch (err) {
        console.error('[Клієнт] Помилка:', err.message);
        socket.destroy();
    }
});

async function runSecureSessionDemo(socket, sessionKey) {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    const chatMessages = [
        'Привіт, сервере! З’єднання захищене.',
        'Перевірка передачі конфіденційних даних через сеансовий ключ.',
    ];

    for (const text of chatMessages) {
        console.log(`[Клієнт -> Чат]: "${text}"`);
        const encrypted = encryptWithSessionKey(
            JSON.stringify({ kind: 'CHAT', text }),
            sessionKey
        );
        sendMessage(socket, { type: 'SECURE_DATA', encrypted });
        await sleep(400);
    }

    const sampleFileName = 'secret-document.txt';
    const sampleContent =
        'Секретний звіт лабораторії №4.\nПротокол: імітація TLS Handshake.\nСтатус: успішно зашифровано AES-256-GCM.';
    fs.writeFileSync(sampleFileName, sampleContent, 'utf8');

    console.log(`\n[Клієнт -> Файл]: Відправляємо файл "${sampleFileName}"...`);
    const encryptedFile = encryptWithSessionKey(
        JSON.stringify({
            kind: 'FILE',
            filename: sampleFileName,
            content: fs.readFileSync(sampleFileName, 'utf8'),
        }),
        sessionKey
    );
    sendMessage(socket, { type: 'SECURE_DATA', encrypted: encryptedFile });

    await sleep(600);
    console.log('\n[Клієнт] Демонстрацію завершено, закриваємо з’єднання.');
    socket.end();
}