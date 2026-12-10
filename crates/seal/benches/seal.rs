//! One pack chunk (1 MiB) sealed and opened, as a save upload does for every chunk.
use criterion::{Criterion, Throughput, criterion_group, criterion_main};

fn chunk(c: &mut Criterion) {
    let (key, nonce, aad) = ([7u8; 32], [9u8; 12], [1u8; 64]);
    let plaintext = vec![0x5au8; 1 << 20];
    let sealed = ortam_seal::seal(&key, &nonce, &aad, &plaintext).unwrap();
    let mut group = c.benchmark_group("chunk");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));
    let mut out = Vec::with_capacity(sealed.len());
    group.bench_function("seal_append", |b| {
        b.iter(|| {
            out.clear();
            ortam_seal::seal_append(&key, &nonce, &aad, &plaintext, &mut out).unwrap()
        })
    });
    let mut buffer = zeroize::Zeroizing::new(Vec::with_capacity(sealed.len()));
    group.bench_function("open_into", |b| {
        b.iter(|| ortam_seal::open_into(&key, &nonce, &aad, &sealed, &mut buffer).unwrap())
    });
    group.finish();
}

criterion_group!(benches, chunk);
criterion_main!(benches);
