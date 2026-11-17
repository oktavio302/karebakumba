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

// Pelacak percobaan gagal per IP (untuk mendeteksi brute-force tebak kode)
const failedAttemptsByIp = new Map();
const lastAlertByKey = new Map();

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

function getClientMeta(req) {
    const forwarded = req.headers['x-forwarded-for'] || '';
    const ip = forwarded.split(',')[0].trim() || req.headers['x-real-ip'] || 'Unknown IP';
    const city = req.headers['x-vercel-ip-city'] ? decodeURIComponent(req.headers['x-vercel-ip-city']) : '';
    const country = req.headers['x-vercel-ip-country'] || '';
    const location = [city, country].filter(Boolean).join(', ') || 'Tidak diketahui';
    const userAgent = String(req.headers['user-agent'] || 'Unknown UA').slice(0, 180);
    const timeWIB = new Date().toLocaleString('id-ID', {
        timeZone: 'Asia/Jakarta',
        dateStyle: 'full',
        timeStyle: 'long'
    });
    return { ip, location, userAgent, timeWIB };
}

async function sendSecurityAlert(severity, title, details, req) {
    const meta = getClientMeta(req);
    const dedupeKey = `${severity}:${meta.ip}:${details.attemptedCode || ''}`;
    const now = Date.now();

    // Anti-spam: batasi alert identik dari IP & kode yang sama maksimal 1x per 60 detik
    const prev = lastAlertByKey.get(dedupeKey) || 0;
    if (now - prev < 60000) {
        return;
    }
    lastAlertByKey.set(dedupeKey, now);

    const logPayload = {
        tag: 'KAREBA_KUMBA_SECURITY_ALERT',
        severity,
        title,
        timeWIB: meta.timeWIB,
        ip: meta.ip,
        location: meta.location,
        userAgent: meta.userAgent,
        ...details
    };

    // 1. Selalu catat ke Vercel Runtime Logs (bisa dipantau langsung di Dashboard Vercel -> Logs)
    if (severity === 'CRITICAL') {
        console.error('[SECURITY_ALERT]', JSON.stringify(logPayload));
    } else {
        console.warn('[SECURITY_ALERT]', JSON.stringify(logPayload));
    }

    // 2. Kirim notifikasi real-time ke Telegram / Discord jika ALERT_WEBHOOK_URL diatur di Vercel
    const webhookUrl = String(process.env.ALERT_WEBHOOK_URL || '').trim();
    if (!webhookUrl) {
        console.warn('[SECURITY_ALERT_NO_WEBHOOK] ALERT_WEBHOOK_URL belum terbaca di environment Vercel.');
        return;
    }

    const emoji = severity === 'CRITICAL' ? '🚨' : '⚠️';
    const safeCode = details.attemptedCode ? String(details.attemptedCode).slice(0, 40) : '-';

    try {
        if (webhookUrl.includes('api.telegram.org')) {
            const htmlText = [
                `${emoji} <b>${escapeHtml(title)}</b>`,
                `• <b>Level:</b> ${escapeHtml(severity)}`,
                `• <b>Waktu:</b> ${escapeHtml(meta.timeWIB)}`,
                `• <b>Kode Dicoba:</b> <code>${escapeHtml(safeCode)}</code>`,
                `• <b>IP &amp; Lokasi:</b> <code>${escapeHtml(meta.ip)}</code> (${escapeHtml(meta.location)})`,
                `• <b>Keterangan:</b> ${escapeHtml(details.note || '-')}`,
                `• <b>Browser:</b> ${escapeHtml(meta.userAgent)}`
            ].join('\n');

            const urlObj = new URL(webhookUrl);
            const chatId = urlObj.searchParams.get('chat_id');
            urlObj.searchParams.delete('chat_id');

            const tgRes = await fetch(urlObj.toString(), {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: chatId,
                    text: htmlText,
                    parse_mode: 'HTML'
                })
            });

            if (!tgRes.ok) {
                const errBody = await tgRes.text();
                console.error('[SECURITY_ALERT_TELEGRAM_ERROR]', tgRes.status, errBody);
            }
        } else {
            // Format Discord Webhook Embed
            const color = severity === 'CRITICAL' ? 15548997 : 16753920;
            const dcRes = await fetch(webhookUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: 'Kareba Kumba Security Guard',
                    embeds: [{
                        title: `${emoji} ${title}`,
                        color,
                        fields: [
                            { name: 'Level Peringatan', value: severity, inline: true },
                            { name: 'Kode Dicoba', value: `\`${safeCode}\``, inline: true },
                            { name: 'Waktu (WIB)', value: meta.timeWIB, inline: false },
                            { name: 'IP Pengakses', value: `\`${meta.ip}\``, inline: true },
                            { name: 'Perkiraan Lokasi', value: meta.location, inline: true },
                            { name: 'Detail Kejadian', value: details.note || '-', inline: false },
                            { name: 'Device / Browser', value: meta.userAgent, inline: false }
                        ],
                        footer: { text: 'Portal Seleksi KKN-PPM UGM Kareba Kumba 2027' }
                    }]
                })
            });

            if (!dcRes.ok) {
                const errBody = await dcRes.text();
                console.error('[SECURITY_ALERT_DISCORD_ERROR]', dcRes.status, errBody);
            }
        }
    } catch (err) {
        console.error('[SECURITY_ALERT_DELIVERY_FAILED]', err.message);
    }
}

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
        await sendSecurityAlert('WARNING', 'Percobaan Akses Method Tidak Sah', {
            attemptedCode: '-',
            note: `Mengirim request HTTP ${req.method} ke /api/cek`
        }, req);
        return res.status(405).json({ status: 'ERROR', message: 'Method not allowed' });
    }

    let body = {};
    try {
        body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    } catch (parseErr) {
        await sendSecurityAlert('WARNING', 'Payload Tidak Valid ke Endpoint Seleksi', {
            attemptedCode: 'MALFORMED_JSON',
            note: 'Seseorang mengirim payload JSON rusak langsung ke /api/cek'
        }, req);
        return res.status(400).json({ status: 'ERROR', message: 'Invalid request payload' });
    }

    const rawCode = String(body.code || '').trim();
    const queryKey = rawCode.replace(/\s+/g, '').toUpperCase();

    // 1. DETEKSI & BLOKIR PERCOBAAN BYPASS SEBELUM JADWAL BUKA
    if (!isOpen) {
        await sendSecurityAlert('WARNING', 'Percobaan Masuk Sebelum Portal Dibuka!', {
            attemptedCode: queryKey || '(kosong)',
            note: 'Pengunjung membypass tampilan countdown (lewat Console/API) dan mencoba mengecek kode sebelum 19 Nov 2026 15:00 WIB. Akses berhasil diblokir server.'
        }, req);

        return res.status(403).json({
            status: 'LOCKED',
            message: 'Portal pengumuman belum dibuka. Hasil seleksi baru dapat diakses pada Kamis, 19 November 2026 pukul 15:00:00 WIB.'
        });
    }

    if (!rawCode) {
        return res.status(400).json({
            status: 'NOT_FOUND',
            message: 'Silakan masukkan Kode Registrasi Tim.'
        });
    }

    // 2. RATE-LIMIT & DETEKSI BRUTE-FORCE TEBAK KODE SETELAH PORTAL DIBUKA
    const meta = getClientMeta(req);
    const failCount = failedAttemptsByIp.get(meta.ip) || 0;
    if (failCount >= 10) {
        return res.status(429).json({
            status: 'LOCKED',
            message: 'Terlalu banyak percobaan kode yang salah dari perangkat Anda. Silakan tunggu beberapa menit sebelum mencoba kembali.'
        });
    }

    try {
        const matched = unlockTeamRecord(queryKey);

        if (matched) {
            // Double-guard darurat: pastikan data tidak pernah keluar sebelum jadwal buka
            if (Date.now() < TARGET_TIMESTAMP) {
                await sendSecurityAlert('CRITICAL', 'CRITICAL: Anomali Validasi Waktu Terdeteksi!', {
                    attemptedCode: queryKey,
                    note: 'Sistem mendeteksi percobaan pembacaan data sebelum TARGET_TIMESTAMP. Pengiriman data dibatalkan paksa.'
                }, req);
                return res.status(403).json({ status: 'LOCKED', message: 'Akses ditolak.' });
            }

            failedAttemptsByIp.delete(meta.ip);
            return res.status(200).json({
                status: 'OK',
                record: matched
            });
        }

        const updatedFails = failCount + 1;
        failedAttemptsByIp.set(meta.ip, updatedFails);

        // Kirim peringatan jika satu IP salah memasukkan kode >= 5 kali berturut-turut
        if (updatedFails === 5 || updatedFails === 10) {
            await sendSecurityAlert('WARNING', 'Indikasi Brute-Force / Tebak Kode Registrasi', {
                attemptedCode: queryKey,
                note: `IP ini sudah gagal memasukkan kode registrasi sebanyak ${updatedFails} kali berturut-turut.`
            }, req);
        }

        return res.status(200).json({
            status: 'NOT_FOUND',
            message: 'Mohon Maaf! Kode Registrasi tidak ditemukan. Silakan periksa kembali Kode Registrasi yang diberikan panitia.'
        });
    } catch (err) {
        await sendSecurityAlert('CRITICAL', 'Error Internal Server Saat Verifikasi', {
            attemptedCode: queryKey,
            note: `Terjadi exception pada server: ${err.message}`
        }, req);

        return res.status(500).json({
            status: 'ERROR',
            message: 'Terjadi kesalahan pada server saat memverifikasi kode.'
        });
    }
};
