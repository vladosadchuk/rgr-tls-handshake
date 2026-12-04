const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const {
    generateHelloRandom,
    generatePremasterSecret,
    encryptPremaster,
    deriveSessionKey,
    encryptWithSessionKey,
    decryptWithSessionKey,
    sha256Fingerprint
} = require('./crypto_utils');
const { sendPacket, attachPacketReader } = require('./protocol');

function connectTlsSimulationClient({ host = '127.0.0.1', port = 8443, onEvent } = {}) {
    return new Promise((resolve, reject) => {
        const socket = net.createConnection({ host, port });
        const emitEvent = (ev) => {
            if (onEvent) onEvent(ev);
        };

        const state = {
            clientRandom: generateHelloRandom(),
            serverRandom: null,
            serverPublicKeyPem: null,
            premasterSecret: null,
            sessionKey: null,
            handshakeComplete: false,
            pendingWaiters: []
        };

        socket.on('error', reject);

        socket.on('connect', () => {
            const clientGreeting = `Привіт клієнта #${state.clientRandom.slice(0, 8)}`;
            console.log(`\n[Клієнт | Крок 1] Ініціювання рукостискання: надсилаємо "${clientGreeting}" | clientRandom=${state.clientRandom.slice(0, 24)}...`);

            emitEvent({
                step: 1,
                clientGreeting,
                clientRandom: state.clientRandom
            });

            sendPacket(socket, {
                type: 'CLIENT_HELLO',
                greeting: clientGreeting,
                clientRandom: state.clientRandom
            });
        });

        attachPacketReader(socket, (msg) => {
            try {
                switch (msg.type) {
                    case 'SERVER_HELLO': {
                        state.serverRandom = msg.serverRandom;
                        state.serverPublicKeyPem = msg.publicKeyPem;
                        console.log(`[Клієнт | Крок 2] Отримано "${msg.greeting}" та відкритий RSA-ключ сервера`);

                        // Крок 3: У базовому варіанті перевірку сертифіката в ЦС пропускаємо згідно з методичкою
                        console.log('[Клієнт | Крок 3] Автентифікація сертифіката у ЦС: пропущено (базовий варіант РГР)');

                        // Крок 4: Генеруємо та шифруємо секрет premaster публічним ключем сервера
                        state.premasterSecret = generatePremasterSecret();
                        const encryptedPremaster = encryptPremaster(state.premasterSecret, state.serverPublicKeyPem);
                        console.log(`[Клієнт | Крок 4] Згенеровано premaster (${state.premasterSecret.length} байт) та зашифровано RSA-OAEP відкритим ключем сервера`);

                        sendPacket(socket, {
                            type: 'PREMASTER_EXCHANGE',
                            encryptedPremaster
                        });

                        // Крок 5: Генерація сеансового ключа з clientRandom, serverRandom та premaster
                        state.sessionKey = deriveSessionKey(
                            state.premasterSecret,
                            state.clientRandom,
                            state.serverRandom
                        );
                        const keyFp = sha256Fingerprint(state.sessionKey).slice(0, 24);
                        console.log(`[Клієнт | Крок 5] Згенеровано симетричний ключ сеансу AES-256-GCM (відбиток SHA-256: ${keyFp}...)`);

                        // Крок 6: Відправка повідомлення "готовий", зашифрованого сеансовим ключем
                        const clientFinishedEncrypted = encryptWithSessionKey('готовий', state.sessionKey);
                        console.log('[Клієнт | Крок 6] Надсилаємо повідомлення "готовий", зашифроване сеансовим ключем');
                        sendPacket(socket, {
                            type: 'CLIENT_FINISHED',
                            encryptedPayload: clientFinishedEncrypted
                        });

                        emitEvent({
                            step: 4,
                            premasterHex: state.premasterSecret.toString('hex'),
                            encryptedPremasterPreview: `${encryptedPremaster.slice(0, 64)}...`,
                            clientSessionKeyFingerprint: sha256Fingerprint(state.sessionKey),
                            clientFinishedCiphertext: clientFinishedEncrypted
                        });
                        break;
                    }

                    case 'SERVER_FINISHED': {
                        const serverReadyText = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey).toString('utf8');
                        console.log(`[Клієнт | Крок 6] Отримано та розшифровано відповідь сервера: "${serverReadyText}"`);

                        if (serverReadyText !== 'готовий') {
                            throw new Error('Невірне повідомлення готовності сервера');
                        }

                        state.handshakeComplete = true;
                        console.log('[Клієнт | Крок 7] Рукостискання завершено! Захищений канал зв’язку готовий до передачі даних.\n');

                        resolve({
                            socket,
                            getSessionKeyFingerprint: () => sha256Fingerprint(state.sessionKey),
                            sendChatMessage(text) {
                                return new Promise((resAck) => {
                                    const encryptedPayload = encryptWithSessionKey(text, state.sessionKey);
                                    state.pendingWaiters.push({ type: 'SECURE_CHAT_ACK', resolve: resAck });
                                    sendPacket(socket, { type: 'SECURE_CHAT', encryptedPayload });
                                });
                            },
                            sendTextFile(filePath) {
                                return new Promise((resAck) => {
                                    const absPath = path.resolve(filePath);
                                    const fileBuf = fs.readFileSync(absPath);
                                    const envelope = {
                                        fileName: path.basename(absPath),
                                        contentBase64: fileBuf.toString('base64'),
                                        sha256: sha256Fingerprint(fileBuf)
                                    };
                                    const encryptedPayload = encryptWithSessionKey(JSON.stringify(envelope), state.sessionKey);
                                    state.pendingWaiters.push({ type: 'SECURE_FILE_ACK', resolve: resAck });
                                    sendPacket(socket, { type: 'SECURE_FILE', encryptedPayload });
                                });
                            },
                            close() {
                                socket.end();
                            }
                        });
                        break;
                    }

                    case 'SECURE_CHAT_ACK': {
                        const reply = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey).toString('utf8');
                        console.log(`[Клієнт | Відповідь сервера]: ${reply}`);
                        const idx = state.pendingWaiters.findIndex((w) => w.type === 'SECURE_CHAT_ACK');
                        if (idx !== -1) {
                            const waiter = state.pendingWaiters.splice(idx, 1)[0];
                            waiter.resolve(reply);
                        }
                        break;
                    }

                    case 'SECURE_FILE_ACK': {
                        const ackJson = decryptWithSessionKey(msg.encryptedPayload, state.sessionKey).toString('utf8');
                        const ack = JSON.parse(ackJson);
                        console.log(`[Клієнт | Файл доставлено]: збережено як "${ack.savedAs}" (${ack.sizeBytes} байт, SHA-256 OK=${ack.sha256Verified})`);
                        const idx = state.pendingWaiters.findIndex((w) => w.type === 'SECURE_FILE_ACK');
                        if (idx !== -1) {
                            const waiter = state.pendingWaiters.splice(idx, 1)[0];
                            waiter.resolve(ack);
                        }
                        break;
                    }
                }
            } catch (err) {
                reject(err);
            }
        });
    });
}

if (require.main === module) {
    const PORT = Number(process.env.PORT || 8443);
    connectTlsSimulationClient({ port: PORT })
        .then((channel) => {
            console.log('Команди інтерактивного режиму:');
            console.log('  • Введіть будь-який текст і натисніть Enter для захищеного чату');
            console.log('  • Введіть /file sample_secret_file.txt для зашифрованої передачі файлу');
            console.log('  • Введіть /exit для завершення сеансу\n');

            const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'TLS-Chat> ' });
            rl.prompt();

            rl.on('line', async (line) => {
                const trimmed = line.trim();
                if (!trimmed) {
                    rl.prompt();
                    return;
                }
                if (trimmed === '/exit') {
                    channel.close();
                    rl.close();
                    return;
                }
                if (trimmed.startsWith('/file ')) {
                    const targetFile = trimmed.slice(6).trim();
                    try {
                        await channel.sendTextFile(targetFile);
                    } catch (e) {
                        console.error('Помилка відправки файлу:', e.message);
                    }
                    rl.prompt();
                    return;
                }
                await channel.sendChatMessage(trimmed);
                rl.prompt();
            });
        })
        .catch((err) => {
            console.error('Помилка клієнта:', err.message);
            process.exit(1);
        });
}

module.exports = { connectTlsSimulationClient };
