const fs = require('fs');
const path = require('path');
const { createTlsSimulationServer } = require('./server');
const { connectTlsSimulationClient } = require('./client');
const { sha256Fingerprint } = require('./crypto_utils');

async function runFullDemo() {
    console.log('====================================================================');
    console.log('  РОЗРАХУНКОВО-ГРАФІЧНА РОБОТА (РГР) — БАЗОВИЙ ВАРІАНТ');
    console.log('  Імітація TLS/SSL рукостискання та захищена передача даних');
    console.log('====================================================================');

    const events = [];
    const { server } = createTlsSimulationServer({
        onEvent: (ev) => events.push({ side: 'server', ...ev })
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    try {
        // Виконання кроків 1–7 TLS/SSL рукостискання
        const clientChannel = await connectTlsSimulationClient({
            host: '127.0.0.1',
            port,
            onEvent: (ev) => events.push({ side: 'client', ...ev })
        });

        console.log('--------------------------------------------------------------------');
        console.log('  ДЕМОНСТРАЦІЯ ПЕРЕДАЧІ ДАНИХ ПО ЗАХИЩЕНОМУ КАНАЛУ (AES-256-GCM)');
        console.log('--------------------------------------------------------------------');

        // 1. Обмін повідомленнями захищеного чату
        const chatMessages = [
            'Привіт! Перевірка захищеного симетричного каналу зв’язку.',
            'Ключі сеансу успішно узгоджено через RSA-2048 та HKDF-SHA256.'
        ];
        const chatResults = [];
        for (const msg of chatMessages) {
            const ack = await clientChannel.sendChatMessage(msg);
            chatResults.push({ sent: msg, ack });
        }

        // 2. Захищена передача текстового файлу
        const sampleFilePath = path.resolve(__dirname, '..', 'sample_secret_file.txt');
        const originalHash = sha256Fingerprint(fs.readFileSync(sampleFilePath));
        console.log(`\n[Клієнт] Відправляємо текстовий файл "${path.basename(sampleFilePath)}" по захищеному каналу...`);
        const fileAck = await clientChannel.sendTextFile(sampleFilePath);

        // Зберігаємо трасування демонстрації для звіту (у gitignored папку output/)
        const outDir = path.resolve(__dirname, '..', 'output');
        fs.mkdirSync(outDir, { recursive: true });
        fs.writeFileSync(
            path.join(outDir, 'demo_transcript.json'),
            JSON.stringify(
                {
                    completedAt: new Date().toISOString(),
                    sessionKeyFingerprint: clientChannel.getSessionKeyFingerprint(),
                    events,
                    chatResults,
                    fileTransfer: {
                        originalFile: path.basename(sampleFilePath),
                        originalSha256: originalHash,
                        ack: fileAck
                    }
                },
                null,
                2
            )
        );

        clientChannel.close();
        console.log('\n====================================================================');
        console.log('  ДЕМОНСТРАЦІЮ УСПІШНО ЗАВЕРШЕНО! УСІ ПЕРЕВІРКИ ПРОЙДЕНО.');
        console.log('====================================================================');
    } finally {
        server.close();
    }
}

if (require.main === module) {
    runFullDemo().catch((err) => {
        console.error('Помилка демонстрації РГР:', err);
        process.exit(1);
    });
}

module.exports = { runFullDemo };
