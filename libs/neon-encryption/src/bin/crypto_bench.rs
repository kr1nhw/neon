//! M5.1 百万级加解密性能基准（AES-256-CTR / AES-256-GCM-SIV，
//! 内存预生成数据，避免磁盘 IO 掩盖 CPU 差异）。
//!
//! 对比组：
//! - baseline：无加密路径的等价缓冲处理（memcpy）
//! - ctr_encrypt / ctr_decrypt / ctr_roundtrip：CTR 加解密（WAL-at-rest 算法）
//! - gcm_siv_encrypt / gcm_siv_decrypt：GCM-SIV 加解密（Layer-at-rest 算法）
//!
//! 输出 records/s、MB/s、ns/op。

use std::io::{Read, Write};
use std::hint::black_box;
use std::time::{Duration, Instant};

use neon_encryption::ctr::Aes256CtrCipher;
use neon_encryption::gcm_siv::Aes256GcmSivCipher;

/// CTR/GCM-SIV 使用 32B AES-256 密钥。
const KEY: [u8; 32] = [0x5a; 32];
const SIZES: &[usize] = &[128, 1024, 6144, 8192];
/// 每尺寸的总操作次数（百万级）。
const N_OPS: usize = 1_000_000;
const N_ROUNDTRIP: usize = 500_000;

fn make_buf(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    // 确定性伪随机填充（避免全零/全同字节的极端压缩路径差异）
    let mut x: u64 = 0x9E3779B97F4A7C15;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }
    buf
}

struct Stats {
    ops: usize,
    total: Duration,
}

impl Stats {
    fn ns_per_op(&self) -> f64 {
        self.total.as_nanos() as f64 / self.ops as f64
    }

    fn records_per_s(&self) -> f64 {
        self.ops as f64 / self.total.as_secs_f64()
    }

    fn mb_per_s(&self, len: usize) -> f64 {
        self.records_per_s() * len as f64 / 1024.0 / 1024.0
    }
}

fn bench<F: FnMut(&mut [u8])>(name: &str, len: usize, ops: usize, mut f: F) -> Stats {
    let mut buf = make_buf(len);
    let mut scratch = vec![0u8; len];
    // 预热
    for _ in 0..1000 {
        f(&mut buf);
    }
    let start = Instant::now();
    for _ in 0..ops {
        black_box(f(&mut black_box(&mut buf)));
    }
    let total = start.elapsed();
    black_box(&mut scratch);
    let stats = Stats {
        ops,
        total,
    };
    println!(
        "{name:<10} size={len:>5}B ops={ops:>9} {:.2} records/s {:>9.2} MB/s {:>8.2} ns/op",
        stats.records_per_s(),
        stats.mb_per_s(len),
        stats.ns_per_op(),
    );
    stats
}

fn main() {
    println!("=== Neon AES-256 CTR/GCM-SIV million-scale benchmark ===");
    println!("ops per size: encrypt/decrypt={N_OPS}, roundtrip={N_ROUNDTRIP}");
    println!("{}", "-".repeat(90));

    let ctr = Aes256CtrCipher::new(&KEY);
    let gcm_siv = Aes256GcmSivCipher::new(&KEY);
    let counter = [0x42u8; 16];
    let nonce = [0x42u8; 12];
    let aad = b"neon-bench-aad";

    for &len in SIZES {
        println!("\n-- size {len} B --");
        // baseline：无加密路径的缓冲处理（复制）
        let mut scratch = vec![0u8; len];
        bench("baseline", len, N_OPS, |buf| {
            scratch.copy_from_slice(buf);
            buf.copy_from_slice(&scratch);
        });

        println!("\n  -- CTR (WAL-at-rest 算法) --");
        bench("ctr_encrypt", len, N_OPS, |buf| {
            ctr.encrypt(&counter, buf);
        });
        bench("ctr_decrypt", len, N_OPS, |buf| {
            ctr.decrypt(&counter, buf);
        });
        bench("ctr_roundtrip", len, N_ROUNDTRIP, |buf| {
            ctr.encrypt(&counter, buf);
            ctr.decrypt(&counter, buf);
        });

        println!("\n  -- GCM-SIV (Layer-at-rest 算法) --");
        bench("gcm_siv_encrypt", len, N_OPS, |buf| {
            let out = gcm_siv.encrypt_vec(&nonce, &buf[..len], aad);
            black_box(out);
        });
        bench("gcm_siv_decrypt", len, N_OPS, |buf| {
            // 为逼近真实路径，先加密一次得到带 tag 的密文，再解密
            let ct = gcm_siv.encrypt_vec(&nonce, &buf[..len], aad);
            let pt = gcm_siv.decrypt_vec(&nonce, &ct, aad).expect("bench decrypt");
            black_box(pt);
        });
    }

    bench_disk_path();
}

/// 磁盘路径对比：真实文件顺序写读 6KB blob（复用 layer blob 的 [header][data] 格式），
/// 对比明文透传与 GCM-SIV 加密（写加密 + 读解密）的端到端吞吐。
fn bench_disk_path() {
    const N: usize = 100_000;
    const LEN: usize = 6144;
    const PREFIX: usize = 8; // KeyDescriptor 4B + orig_len 4B

    let gcm_siv = Aes256GcmSivCipher::new(&KEY);
    let nonce = [0x42u8; 12];
    let aad = b"neon-bench-aad";
    let data = make_buf(LEN);
    let mut encrypted = vec![0u8; PREFIX + LEN + 16];
    encrypted[..4].copy_from_slice(&0x0300_0001u32.to_be_bytes()); // descriptor: GCM-SIV, v1
    encrypted[4..8].copy_from_slice(&(LEN as u32).to_be_bytes());
    let ct = gcm_siv.encrypt_vec(&nonce, &data, aad);
    encrypted[8..8 + ct.len()].copy_from_slice(&ct);
    let enc_len = encrypted.len();

    let path = std::env::temp_dir().join("neon_enc_disk_bench.dat");

    // 明文路径：写 [4B len][data]，读回
    let t0 = Instant::now();
    {
        let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&path).unwrap());
        for _ in 0..N {
            w.write_all(&(LEN as u32).to_be_bytes()).unwrap();
            w.write_all(&data).unwrap();
        }
        w.flush().unwrap();
    }
    let write_plain = t0.elapsed();
    let t0 = Instant::now();
    {
        let mut r = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&path).unwrap());
        let mut hdr = [0u8; 4];
        let mut buf = vec![0u8; LEN];
        let mut sum = 0u64;
        for _ in 0..N {
            r.read_exact(&mut hdr).unwrap();
            r.read_exact(&mut buf).unwrap();
            sum = sum.wrapping_add(buf.iter().map(|&b| b as u64).sum::<u64>());
        }
        black_box(sum);
    }
    let read_plain = t0.elapsed();

    // 加密路径：写 [4B len][desc+len+ct]，读回并解密
    let t0 = Instant::now();
    {
        let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&path).unwrap());
        for _ in 0..N {
            w.write_all(&(enc_len as u32).to_be_bytes()).unwrap();
            w.write_all(&encrypted).unwrap();
        }
        w.flush().unwrap();
    }
    let write_enc = t0.elapsed();
    let t0 = Instant::now();
    {
        let mut r = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&path).unwrap());
        let mut hdr = [0u8; 4];
        let mut buf = vec![0u8; enc_len];
        let mut sum = 0u64;
        for _ in 0..N {
            r.read_exact(&mut hdr).unwrap();
            r.read_exact(&mut buf).unwrap();
            let ct = &buf[PREFIX..];
            let pt = gcm_siv
                .decrypt_vec(&nonce, ct, aad)
                .expect("bench decrypt");
            sum = sum.wrapping_add(buf[8..8 + LEN].iter().map(|&b| b as u64).sum::<u64>());
            sum = sum.wrapping_add(pt.len() as u64);
        }
        black_box(sum);
    }
    let read_enc = t0.elapsed();
    let _ = std::fs::remove_file(&path);

    println!("\n-- disk path (real file, {N} x {LEN}B, sequential) --");
    for (name, t, extra_crypto) in [
        ("write_plain", write_plain, false),
        ("read_plain", read_plain, false),
        ("write_enc", write_enc, true),
        ("read_enc", read_enc, true),
    ] {
        let bytes = N * if extra_crypto { enc_len } else { LEN };
        println!(
            "{name:<12} {:.2}s  {:>9.2} MB/s  {:>8.1} ns/blob",
            t.as_secs_f64(),
            bytes as f64 / t.as_secs_f64() / 1024.0 / 1024.0,
            t.as_nanos() as f64 / N as f64,
        );
    }
}
