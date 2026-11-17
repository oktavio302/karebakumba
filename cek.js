const crypto = require('crypto');

// Jadwal buka resmi: Kamis, 19 November 2026 pukul 15:00:00 WIB (GMT+0700)
const TARGET_TIMESTAMP = new Date('2026-11-19T15:00:00+07:00').getTime();

// Database terenkripsi AES-256-GCM (hanya tersimpan di server Vercel, tidak pernah dikirim ke browser sebelum jadwal buka)
const ENCRYPTED_DATABASE = [
          {
                    "s": "jQMXWZBcOjEq7e3uBfhfFw==",
                    "i": "B/4rrEcL/VN7AIgR",
                    "d": "+Aur5BoW7/rHKzXVrqOgkraRWFgz14BRQgbEUlHyegnW0LcI+yRLVxvQq9eD2ql7pGIGo7U4Pr7PpT7x0/M5Vn4GPjdLMqq/Zzd1zmiaWY8ZRR9k7uXQZTJoXC5De7hWBHxeAdau6MgQLVPE+T5kYgLVczfWuKCx7wm6LMxl4wMi"
          },
          {
                    "s": "2LlZwUGX1pBugNooDhMpKQ==",
                    "i": "o575c4kbBq1mrmud",
                    "d": "MHoHfl30Qy925QWc3uhTMpxO6K1CB17cuGNQXOLNNf5aD/SoTCLZh9amkBzTKiDtYURIYLuA5cFpqmrJwYlwjzDV3yyIqS46t6daTvWYZlA0XoGirUJ4vzKcEAjXxlNf54BeIgnY65wDO8wuaemMZ97q+cFaMIF2EHjjKQ=="
          },
          {
                    "s": "IY0MLIGhzTMz7tt61QjNUQ==",
                    "i": "e+c7hso+q6X6IW5n",
                    "d": "4oRR4hyPKniVW1DRQxxGLdMZdjbTOy0sxql+ENzfK3IXv4DLwKwAG0Lol8iYT1gte4FXYnidq5R1OQ6jZW7cwg2XG5wxY9G6H/f3NEbjiocQQPzYGqg+4bJo47OUGv1spd6n759Az6b3iwGDVFxWTg2Iksc7uD3oH4Ji2Qe5"
          },
          {
                    "s": "eA+MXXxzfL4ZSCPcDbzv0A==",
                    "i": "RfaP2KGm6fX/AONi",
                    "d": "sTlRxh0jh2BvJIrwgIvGXv6xOhpax0hVLvjmdQtCoQuYnsIatC2+lS852xIRVFMp/y0OEftCTwPsPoxDv7joWmMx4iFABBh7DF1tr1ltL2hxTmQmOMdMLVZjqkA+gt5NkSbRlXAKxSoy7o/nclDhFTlqk7kLB7PwWTFYSyg1Xw=="
          },
          {
                    "s": "oYD6nZ1nhClTloAOMD7Y+A==",
                    "i": "YYE2ksI7/C/WGi+l",
                    "d": "Dgm5cvHC4CDI/+5MFYroVtRInPUjPRizRAtKFdOp4Hn6yJfshG+C/oWs6MQqeYeoLTtEs3FuuqPeStLb7HeMZ51ZX1fJfZ/0MSjGOZLozcl/oJ41j7LEdphDHn/17WLVSs+4NK50/RTpVI5Ej1483zUGz0DHOIY14j5b"
          }
];

function deriveAesKey(passcode, saltBuf) {
    return crypto.pbkdf2Sync(passcode, saltBuf, 120000, 32, 'sha256');
}

function unlockTeamRecord(code) {
    for (const record of ENCRYPTED_DATABASE) {
        try {
            const salt = Buffer.from(record.s, 'base64');
            const iv = Buffer.from(record.i, 'base64');
            const fullCipher = Buffer.from(record.d, 'base64');

            // Web Crypto AES-GCM menggabungkan 16-byte authTag di akhir ciphertext
            const authTag = fullCipher.subarray(fullCipher.length - 16);
            const ciphertext = fullCipher.subarray(0, fullCipher.length - 16);

            const key = deriveAesKey(code, salt);
            const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
            decipher.setAuthTag(authTag);

            const decrypted = Buffer.concat([
                decipher.update(ciphertext),
                decipher.final()
            ]);

            return JSON.parse(decrypted.toString('utf8'));
        } catch (err) {
            // Kode tidak cocok untuk entri ini, lanjut ke entri berikutnya
        }
    }
    return null;
}

module.exports = async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    const now = Date.now();
    const isOpen = now >= TARGET_TIMESTAMP;

    // Endpoint GET untuk sinkronisasi waktu server ke countdown browser
    if (req.method === 'GET') {
        return res.status(200).json({
            serverNow: now,
            target: TARGET_TIMESTAMP,
            open: isOpen
        });
    }

    if (req.method !== 'POST') {
        return res.status(405).json({ status: 'ERROR', message: 'Method not allowed' });
    }

    // Proteksi sisi server: tolak seluruh pengecekan kode sebelum jadwal resmi tiba
    if (!isOpen) {
        return res.status(403).json({
            status: 'LOCKED',
            message: 'Portal pengumuman belum dibuka. Hasil seleksi baru dapat diakses pada Kamis, 19 November 2026 pukul 15:00:00 WIB.'
        });
    }

    try {
        const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
        const rawCode = String(body.code || '').trim();
        if (!rawCode) {
            return res.status(400).json({
                status: 'NOT_FOUND',
                message: 'Silakan masukkan Kode Registrasi Tim.'
            });
        }

        const queryKey = rawCode.replace(/\s+/g, '').toUpperCase();
        const matched = unlockTeamRecord(queryKey);

        if (matched) {
            return res.status(200).json({
                status: 'OK',
                record: matched
            });
        }

        return res.status(200).json({
            status: 'NOT_FOUND',
            message: 'Mohon Maaf! Kode Registrasi tidak ditemukan. Silakan periksa kembali Kode Registrasi yang diberikan panitia.'
        });
    } catch (err) {
        return res.status(500).json({
            status: 'ERROR',
            message: 'Terjadi kesalahan pada server saat memverifikasi kode.'
        });
    }
};
