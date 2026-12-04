/**
 * Допоміжний рівень кадрування повідомлень поверх TCP-потоку:
 * [4 байти UInt32BE — довжина JSON у байтах] + [UTF-8 JSON payload]
 */
function sendPacket(socket, messageObj) {
    const jsonBytes = Buffer.from(JSON.stringify(messageObj), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(jsonBytes.length, 0);
    socket.write(Buffer.concat([header, jsonBytes]));
}

function attachPacketReader(socket, onMessage) {
    let buffer = Buffer.alloc(0);

    socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);

        while (buffer.length >= 4) {
            const bodyLength = buffer.readUInt32BE(0);
            if (buffer.length < 4 + bodyLength) {
                break;
            }
            const jsonSlice = buffer.subarray(4, 4 + bodyLength);
            buffer = buffer.subarray(4 + bodyLength);

            try {
                const parsed = JSON.parse(jsonSlice.toString('utf8'));
                onMessage(parsed);
            } catch (err) {
                console.error('[Protocol Error] Некоректний JSON кадр:', err.message);
            }
        }
    });
}

module.exports = {
    sendPacket,
    attachPacketReader
};
