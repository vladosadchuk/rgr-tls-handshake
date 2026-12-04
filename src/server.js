const net = require('net');
const fs = require('fs');
const path = require('path');
const {
    generateHelloRandom,
    generateServerRsaKeyPair,
    decryptPremaster,
    deriveSessionKey,
    encryptWithSessionKey,
    decryptWithSessionKey,
    sha256Fingerprint
} = require('./crypto_utils');
const { sendPacket, attachPacketReader } = require('./protocol');

function createTlsSimulationServer({ receivedFilesDir = path.resolve(__dirname, '..', 'received_files'), onEvent } = {}) {
    // Сервер генерує пару асиметричних ключів RSA-2048 при старті
    const { publicKey, privateKey } = generateServerRsaKeyPair();
    const emitEvent = (ev) => {
        if (onEvent) onEvent(ev);
    };

    const server = net.createServer((socket) => {
        const state = {
            clientRandom: null,
            serverRandom: null,
            premasterSecret: null,
            sessionKey: null,
            handshakeComplete: false
        };

        console.log(`\n[Сервер] Нове TCP-з'єднання від ${socket.remoteAddress}:${socket.remotePort}`);

        attachPacketReader(socket, (msg) => {
            try {
                switch (msg.type) {
                    // КРОКИ 1–2: Отримання ClientHello та відправка ServerHello + Public Key
                    case 'CLIENT_HELLO': {
                        state.clientRandom = msg.clientRandom;
                        console.log(`[Сервер | Крок 1] Отримано "${msg.greeting}" | clientRandom=${state.clientRandom.slice(0, 24)}...`);

                        state.serverRandom = generateHelloRandom();
                        const serverGreeting = `Привіт сервера #${state.serverRandom.slice(0, 8)}`;

                        console.log(`[Сервер | Крок 2] Відправляємо "${serverGreeting}" + відкритий ключ RSA-2048 клієнту`);
                        sendPacket(socket, {
                            type: 'SERVER_HELLO',
                            greeting: serverGreeting,
                            serverRandom: state.serverRandom,
                            publicKeyPem: publicKey
                        });

                        emitEvent({
                            step: 2,
                            serverGreeting,
                            serverRandom: state.serverRandom,
                            publicKeyPreview: publicKey.split('\n').slice(0, 3).join('\n')
                        });
                        break;
                    }

                    // КРОКИ 4–5: Розшифрування premaster та генерація сеансового ключа
                    case 'PREMASTER_EXCHANGE': {
                        console.log(`[Сервер | Крок 4] Отримано зашифрований секрет premaster (${msg.encryptedPremaster.length} символів Base64)`);
                        state.premasterSecret = decryptPremaster(msg.encryptedPremaster, privateKey);
                        console.log(`[Сервер | Крок 4] Секрет premaster успішно розшифровано приватним ключем RSA (${state.premasterSecret.length} байт)`);

                        state.sessionKey = deriveSessionKey(
                            state.premasterSecret,
                            state.clientRandom,
                            state.serverRandom
                        );
                        const keyFp = sha256Fingerprint(state.sessionKey).slice(0, 24);
                        console.log(`[Сервер | Крок 5] Згенеровано симетричний ключ сеансу AES-256-GCM (відбиток SHA-256: ${keyFp}...)`);

                        emitEvent({
                            step: 5,
                            decryptedPremasterHex: state.premasterSecret.toString('hex'),
                            serverSessionKeyFingerprint: sha256Fingerprint(state.sessionKey)
                        });
                        break;
                    }

                    // КРОКИ 6–7: Обмін зашифрованими повідомленнями "готовий" та завершення рукостискання
                    case 'CLIENT_FINISHED': {
                        const plainBuf = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey);
                        const clientReadyText = plainBuf.toString('utf8');
                        console.log(`[Сервер | Крок 6] Розшифровано повідомлення клієнта: "${clientReadyText}"`);

                        if (clientReadyText !== 'готовий') {
                            throw new Error('Очікувалось підтвердження "готовий" від клієнта');
                        }

                        const serverFinishedEncrypted = encryptWithSessionKey('готовий', state.sessionKey);
                        sendPacket(socket, {
                            type: 'SERVER_FINISHED',
                            encryptedPayload: serverFinishedEncrypted
                        });

                        state.handshakeComplete = true;
                        console.log('[Сервер | Крок 6] Надіслано зашифроване повідомлення сервера: "готовий"');
                        console.log('[Сервер | Крок 7] Рукостискання TLS/SSL успішно завершено! Канал захищено AES-256-GCM.');

                        emitEvent({
                            step: 6,
                            serverFinishedCiphertext: serverFinishedEncrypted
                        });
                        break;
                    }

                    // ЗАХИЩЕНИЙ КАНАЛ: Чат
                    case 'SECURE_CHAT': {
                        if (!state.handshakeComplete) {
                            throw new Error('Спроба передачі даних до завершення рукостискання!');
                        }
                        const decryptedText = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey).toString('utf8');
                        console.log(`[Сервер | Захищений чат] Шифротекст=${msg.encryptedPayload.ciphertext.slice(0, 28)}... -> Розшифровано: "${decryptedText}"`);

                        const replyText = `Сервер отримав повідомлення (${decryptedText.length} симв.): "${decryptedText}"`;
                        const encryptedReply = encryptWithSessionKey(replyText, state.sessionKey);
                        sendPacket(socket, {
                            type: 'SECURE_CHAT_ACK',
                            encryptedPayload: encryptedReply
                        });

                        emitEvent({
                            step: 'chat',
                            wireCiphertext: msg.encryptedPayload,
                            decryptedText,
                            replyText
                        });
                        break;
                    }

                    // ЗАХИЩЕНИЙ КАНАЛ: Передача текстового файлу
                    case 'SECURE_FILE': {
                        if (!state.handshakeComplete) {
                            throw new Error('Спроба передачі файлу до завершення рукостискання!');
                        }
                        const decryptedJson = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey).toString('utf8');
                        const fileEnvelope = JSON.parse(decryptedJson);
                        const fileBuffer = Buffer.from(fileEnvelope.contentBase64, 'base64');
                        const calculatedHash = sha256Fingerprint(fileBuffer);

                        fs.mkdirSync(receivedFilesDir, { recursive: true });
                        const safeName = `received_${path.basename(fileEnvelope.fileName)}`;
                        const savedPath = path.join(receivedFilesDir, safeName);
                        fs.writeFileSync(savedPath, fileBuffer);

                        console.log(`[Сервер | Захищений файл] Отримано та розшифровано файл "${fileEnvelope.fileName}" (${fileBuffer.length} байт)`);
                        console.log(`[Сервер | Захищений файл] Перевірка цілісності SHA-256: ${calculatedHash === fileEnvelope.sha256 ? 'ЗБІГАЄТЬСЯ' : 'ПОМИЛКА'}`);

                        const ackObj = {
                            status: 'OK',
                            savedAs: safeName,
                            sizeBytes: fileBuffer.length,
                            sha256Verified: calculatedHash === fileEnvelope.sha256,
                            sha256: calculatedHash
                        };
                        sendPacket(socket, {
                            type: 'SECURE_FILE_ACK',
                            encryptedPayload: encryptWithSessionKey(JSON.stringify(ackObj), state.sessionKey)
                        });

                        emitEvent({
                            step: 'file',
                            fileName: fileEnvelope.fileName,
                            sizeBytes: fileBuffer.length,
                            sha256: calculatedHash,
                            verified: calculatedHash === fileEnvelope.sha256,
                            savedPath
                        });
                        break;
                    }

                    default:
                        console.warn('[Сервер] Невідомий тип повідомлення:', msg.type);
                }
            } catch (err) {
                console.error('[Сервер | Помилка безпеки]:', err.message);
                socket.destroy();
            }
        });
    });

    return { server, publicKey };
}

if (require.main === module) {
    const PORT = Number(process.env.PORT || 8443);
    const { server } = createTlsSimulationServer();
    server.listen(PORT, '127.0.0.1', () => {
        console.log('====================================================================');
        console.log(`  TLS/SSL Handshake Server запущено на 127.0.0.1:${PORT}`);
        console.log('  Очікування підключення клієнта (запустіть: npm run client)');
        console.log('====================================================================');
    });
}

module.exports = { createTlsSimulationServer };
