/*
 * encutil - password-based file/text encryption utility
 *
 * Ciphers : AES-128, AES-256, 3DES (EDE3)
 * Modes   : CBC + HMAC (encrypt-then-MAC), GCM (AES only)
 * Hashes  : SHA-256, SHA-512 (used for PBKDF2, HMAC and the `hash` command)
 *
 * Key derivation (CBC-HMAC):
 *   Km = PBKDF2(password, salt, iterations, hash)     |Km| = hash output length
 *   Ke = PBKDF2(Km, "encutil-enc-key-v1", 1, hash)     |Ke| = cipher key length
 *   Kh = PBKDF2(Km, "encutil-mac-key-v1", 1, hash)     |Kh| = hash output length
 * Key derivation (GCM):
 *   Ke = PBKDF2(password, salt, iterations, hash)     |Ke| = cipher key length
 *
 * Build (Linux):          gcc -O2 -Wall -Wextra -o encutil encutil.c -lcrypto
 * Build (Windows, MSYS2): gcc -O2 -Wall -Wextra -o encutil.exe encutil.c -lcrypto
 * Build (Windows, MSVC):  cl /O2 /W3 /std:c11 encutil.c /I<openssl>\include
 *                            /link /LIBPATH:<openssl>\lib libcrypto.lib
 * All OS-specific code is behind #ifdef _WIN32 (password echo, stdio binary
 * mode, benchmark timer); the crypto and file format are identical on both,
 * so files encrypted on one OS decrypt on the other.
 */
#ifdef _WIN32
  /* Windows: MinGW-w64 (MSYS2) or MSVC */
  #ifndef _CRT_SECURE_NO_WARNINGS
  #define _CRT_SECURE_NO_WARNINGS        /* MSVC: allow fopen/getenv without *_s */
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN            /* keeps wincrypt.h out (clashes with OpenSSL) */
  #endif
  #include <windows.h>
  #include <io.h>                        /* _setmode, _fileno */
  #include <fcntl.h>                     /* _O_BINARY */
#else
  #define _GNU_SOURCE
  #include <unistd.h>
  #include <termios.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

/* ------------------------------------------------------------------ */
/* File format                                                        */
/* ------------------------------------------------------------------ */
#define MAGIC          "ENCU"
#define FORMAT_VERSION 1
#define SALT_LEN       16
#define GCM_TAG_LEN    16
#define DEFAULT_ITERS  600000
#define ENC_INFO       "encutil-enc-key-v1"
#define MAC_INFO       "encutil-mac-key-v1"

enum cipher_id { CIPHER_AES128 = 1, CIPHER_AES256 = 2, CIPHER_3DES = 3 };
enum mode_id   { MODE_CBC_HMAC = 1, MODE_GCM = 2 };
enum hash_id   { HASH_SHA256 = 1, HASH_SHA512 = 2 };

/*
 * Fixed header (24 bytes) - all multi-byte integers big-endian:
 *   0  magic          4   "ENCU"
 *   4  version        1
 *   5  cipher_id      1
 *   6  mode_id        1
 *   7  hash_id        1
 *   8  iterations     4
 *  12  salt_len       1
 *  13  iv_len         1
 *  14  tag_len        1
 *  15  reserved       1   (0)
 *  16  ct_len         8
 *
 * Complete file layout:
 *
 *   metadata (header | salt) | tag | IV | ciphertext
 *
 * where tag is the HMAC in CBC-HMAC mode, or the GCM tag in GCM mode.
 *
 * HMAC (CBC-HMAC mode) is computed over: header | salt | IV | ciphertext
 *   i.e. every byte of the file except the HMAC field itself.
 * GCM AAD is: header | salt   (IV is bound by GCM itself)
 */
#define HDR_LEN 24

/* OpenSSL's EVP update calls take an int length, so data is fed in pieces.
 * Without this, inputs of 2 GiB or more overflow the int. */
#define CHUNK ((size_t)16 * 1024 * 1024)

struct params {
    int cipher, mode, hash;
    uint32_t iterations;
};

static const EVP_CIPHER *cipher_of(int cipher, int mode)
{
    /* Only the two defined modes are valid. Anything else must be refused,
     * otherwise an unknown mode byte would be treated as CBC without a MAC. */
    if (mode != MODE_CBC_HMAC && mode != MODE_GCM) return NULL;
    switch (cipher) {
    case CIPHER_AES128: return mode == MODE_GCM ? EVP_aes_128_gcm() : EVP_aes_128_cbc();
    case CIPHER_AES256: return mode == MODE_GCM ? EVP_aes_256_gcm() : EVP_aes_256_cbc();
    case CIPHER_3DES:   return mode == MODE_GCM ? NULL : EVP_des_ede3_cbc();
    }
    return NULL;
}
static const EVP_MD *md_of(int hash)
{
    return hash == HASH_SHA512 ? EVP_sha512() : EVP_sha256();
}
static const char *md_name_of(int hash)
{
    return hash == HASH_SHA512 ? "SHA512" : "SHA256";
}
static const char *cipher_name(int c)
{
    return c == CIPHER_AES128 ? "AES-128" : c == CIPHER_AES256 ? "AES-256" : "3DES";
}
static const char *mode_name(int m) { return m == MODE_GCM ? "GCM" : "CBC-HMAC"; }

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */
static void die(const char *msg)
{
    fprintf(stderr, "error: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = v & 0xff; v >>= 8; }
}
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static uint8_t *read_all(const char *path, size_t *len)
{
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    size_t cap = 1 << 16, n = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) die("out of memory");
    for (;;) {
        if (n == cap) {
            cap *= 2;
            uint8_t *nb = realloc(buf, cap);
            if (!nb) die("out of memory");
            buf = nb;
        }
        size_t r = fread(buf + n, 1, cap - n, f);
        n += r;
        if (r == 0) break;
    }
    if (ferror(f)) { perror(path); exit(1); }
    if (f != stdin) fclose(f);
    *len = n;
    return buf;
}

static void write_all(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = strcmp(path, "-") == 0 ? stdout : fopen(path, "wb");
    if (!f) { perror(path); exit(1); }
    if (fwrite(buf, 1, len, f) != len) { perror(path); exit(1); }
    if (f != stdout) fclose(f); else fflush(stdout);
}

static void hexprint(FILE *f, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", b[i]);
}

/* ------------------------------------------------------------------ */
/* Key derivation                                                     */
/* ------------------------------------------------------------------ */
static void pbkdf2(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t saltlen,
                   uint32_t iters, const EVP_MD *md, uint8_t *out, size_t outlen)
{
    if (PKCS5_PBKDF2_HMAC((const char *)pw, (int)pwlen, salt, (int)saltlen,
                          (int)iters, md, (int)outlen, out) != 1)
        die("PBKDF2 failed");
}

/* Derives Ke (and Kh for CBC-HMAC). Returns lengths through pointers. */
static void derive_keys(const struct params *p, const char *password,
                        const uint8_t *salt, uint8_t *ke, size_t *kelen,
                        uint8_t *kh, size_t *khlen)
{
    const EVP_MD *md = md_of(p->hash);
    size_t mdlen = (size_t)EVP_MD_size(md);
    *kelen = (size_t)EVP_CIPHER_key_length(cipher_of(p->cipher, p->mode));
    *khlen = mdlen;

    if (p->mode == MODE_GCM) {
        /* GCM: a single PBKDF2 gives the cipher key directly */
        pbkdf2((const uint8_t *)password, strlen(password), salt, SALT_LEN,
               p->iterations, md, ke, *kelen);
        return;
    }

    uint8_t km[EVP_MAX_MD_SIZE];
    pbkdf2((const uint8_t *)password, strlen(password), salt, SALT_LEN,
           p->iterations, md, km, mdlen);
    pbkdf2(km, mdlen, (const uint8_t *)ENC_INFO, strlen(ENC_INFO), 1, md, ke, *kelen);
    pbkdf2(km, mdlen, (const uint8_t *)MAC_INFO, strlen(MAC_INFO), 1, md, kh, *khlen);
    OPENSSL_cleanse(km, sizeof km);
}

/* ------------------------------------------------------------------ */
/* HMAC via EVP_MAC (OpenSSL 3 API)                                   */
/* ------------------------------------------------------------------ */
/* HMAC over two byte ranges, d1 then d2 (the parts of the file before and
 * after the tag field). */
static void hmac_compute(int hash, const uint8_t *key, size_t keylen,
                         const uint8_t *d1, size_t l1, const uint8_t *d2, size_t l2,
                         uint8_t *out, size_t *outlen)
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) die("EVP_MAC_fetch");
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    if (!ctx) die("EVP_MAC_CTX_new");
    OSSL_PARAM prm[2];
    prm[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)md_name_of(hash), 0);
    prm[1] = OSSL_PARAM_construct_end();
    if (EVP_MAC_init(ctx, key, keylen, prm) != 1 ||
        EVP_MAC_update(ctx, d1, l1) != 1 ||
        EVP_MAC_update(ctx, d2, l2) != 1 ||
        EVP_MAC_final(ctx, out, outlen, EVP_MAX_MD_SIZE) != 1)
        die("HMAC failed");
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

/* ------------------------------------------------------------------ */
/* Encrypt                                                            */
/* ------------------------------------------------------------------ */
static uint8_t *encrypt_buf(const struct params *p, const char *password,
                            const uint8_t *pt, size_t ptlen, size_t *outlen)
{
    const EVP_CIPHER *ciph = cipher_of(p->cipher, p->mode);
    if (!ciph) die("unsupported cipher/mode combination");
    const EVP_MD *md = md_of(p->hash);

    size_t ivlen = (size_t)EVP_CIPHER_iv_length(ciph);       /* 16 AES-CBC, 8 3DES, 12 GCM */
    size_t taglen = p->mode == MODE_GCM ? GCM_TAG_LEN : (size_t)EVP_MD_size(md);
    size_t blk = (size_t)EVP_CIPHER_block_size(ciph);
    size_t ctcap = ptlen + blk;                               /* PKCS#7 padding room */

    /* NIST SP 800-38D limit for one GCM key/IV pair: 2^39 - 256 bits */
    if (p->mode == MODE_GCM && (uint64_t)ptlen > 0xFFFFFFFE0ull)
        die("input too large for AES-GCM (limit is about 64 GiB per file)");
    if (p->cipher == CIPHER_3DES && ptlen > (1ull << 30))
        fprintf(stderr, "warning: 3DES has a 64-bit block; encrypting >1 GiB under one key is unsafe (Sweet32)\n");

    uint8_t salt[SALT_LEN], iv[EVP_MAX_IV_LENGTH];
    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, (int)ivlen) != 1) die("RAND_bytes");

    uint8_t ke[EVP_MAX_KEY_LENGTH], kh[EVP_MAX_MD_SIZE];
    size_t kelen, khlen;
    derive_keys(p, password, salt, ke, &kelen, kh, &khlen);

    /* Layout: header | salt | tag | iv | ct */
    size_t total = HDR_LEN + SALT_LEN + taglen + ivlen + ctcap;
    uint8_t *out = malloc(total);
    if (!out) die("out of memory");
    uint8_t *hdr = out, *psalt = out + HDR_LEN, *ptag = psalt + SALT_LEN,
            *piv = ptag + taglen, *pct = piv + ivlen;

    memcpy(psalt, salt, SALT_LEN);
    memcpy(piv, iv, ivlen);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) die("EVP_CIPHER_CTX_new");
    int len = 0;
    size_t ctlen = 0;

    if (p->mode == MODE_GCM) {
        if (EVP_EncryptInit_ex(ctx, ciph, NULL, NULL, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)ivlen, NULL) != 1 ||
            EVP_EncryptInit_ex(ctx, NULL, NULL, ke, iv) != 1)
            die("EncryptInit (GCM)");
    } else {
        if (EVP_EncryptInit_ex(ctx, ciph, NULL, ke, iv) != 1) die("EncryptInit");
    }

    /* We need the final ct length for the header, and (in GCM) the header is
     * AAD. Since ct_len for CBC is deterministic (PKCS#7) we can fill the
     * header before feeding AAD. */
    size_t ct_final = p->mode == MODE_GCM ? ptlen : (ptlen / blk + 1) * blk;
    memcpy(hdr, MAGIC, 4);
    hdr[4] = FORMAT_VERSION; hdr[5] = (uint8_t)p->cipher; hdr[6] = (uint8_t)p->mode;
    hdr[7] = (uint8_t)p->hash;
    put32(hdr + 8, p->iterations);
    hdr[12] = SALT_LEN; hdr[13] = (uint8_t)ivlen; hdr[14] = (uint8_t)taglen; hdr[15] = 0;
    put64(hdr + 16, ct_final);

    if (p->mode == MODE_GCM) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, out, HDR_LEN + SALT_LEN) != 1) die("GCM AAD");
    }
    for (size_t off = 0; off < ptlen; ) {
        size_t n = ptlen - off < CHUNK ? ptlen - off : CHUNK;
        if (EVP_EncryptUpdate(ctx, pct + ctlen, &len, pt + off, (int)n) != 1) die("EncryptUpdate");
        ctlen += (size_t)len;
        off += n;
    }
    if (EVP_EncryptFinal_ex(ctx, pct + ctlen, &len) != 1) die("EncryptFinal");
    ctlen += (size_t)len;
    if (ctlen != ct_final) die("internal: ciphertext length mismatch");

    /* The tag is only known now, after encryption; write it into the slot
     * reserved between the salt and the IV. */
    if (p->mode == MODE_GCM) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, ptag) != 1) die("GCM tag");
    } else {
        /* Encrypt-then-MAC over header | salt | iv | ciphertext
         * (everything before the tag slot, then everything after it) */
        uint8_t mac[EVP_MAX_MD_SIZE]; size_t hl;
        hmac_compute(p->hash, kh, khlen,
                     out, (size_t)(ptag - out),          /* header | salt      */
                     piv, ivlen + ctlen,                 /* iv | ciphertext    */
                     mac, &hl);
        if (hl != taglen) die("internal: hmac length");
        memcpy(ptag, mac, taglen);
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(ke, sizeof ke);
    OPENSSL_cleanse(kh, sizeof kh);

    *outlen = (size_t)(pct - out) + ctlen;
    return out;
}

/* ------------------------------------------------------------------ */
/* Decrypt                                                            */
/* ------------------------------------------------------------------ */
static uint8_t *decrypt_buf(const char *password, const uint8_t *in, size_t inlen,
                            size_t *outlen, int verbose)
{
    if (inlen < HDR_LEN || memcmp(in, MAGIC, 4) != 0) die("not an encutil file (bad magic)");
    if (in[4] != FORMAT_VERSION) die("unsupported format version");

    struct params p = { .cipher = in[5], .mode = in[6], .hash = in[7], .iterations = get32(in + 8) };
    size_t saltlen = in[12], ivlen = in[13], taglen = in[14];
    uint64_t ctlen = get64(in + 16);

    const EVP_CIPHER *ciph = cipher_of(p.cipher, p.mode);
    if (!ciph || (p.hash != HASH_SHA256 && p.hash != HASH_SHA512)) die("unknown algorithm in header");
    if (saltlen != SALT_LEN || ivlen != (size_t)EVP_CIPHER_iv_length(ciph)) die("bad salt/iv length");
    size_t exp_tag = p.mode == MODE_GCM ? GCM_TAG_LEN : (size_t)EVP_MD_size(md_of(p.hash));
    if (taglen != exp_tag) die("bad tag length");
    if (p.iterations == 0 || p.iterations > 0x7fffffffu) die("bad iteration count");
    size_t fixed = HDR_LEN + saltlen + taglen + ivlen;
    if (inlen < fixed || ctlen != (uint64_t)(inlen - fixed)) die("truncated or corrupt file (length mismatch)");

    /* Layout: header | salt | tag | iv | ct */
    const uint8_t *salt = in + HDR_LEN, *tag = salt + saltlen, *iv = tag + taglen, *ct = iv + ivlen;

    if (verbose)
        fprintf(stderr, "header: %s / %s / %s, %u iterations, ct=%llu bytes\n",
                cipher_name(p.cipher), mode_name(p.mode), md_name_of(p.hash),
                p.iterations, (unsigned long long)ctlen);

    uint8_t ke[EVP_MAX_KEY_LENGTH], kh[EVP_MAX_MD_SIZE];
    size_t kelen, khlen;
    derive_keys(&p, password, salt, ke, &kelen, kh, &khlen);

    /* ---- Step 1: verify authentication BEFORE touching the cipher ---- */
    /* Every non-GCM file is HMAC-verified here; there is no path that skips it. */
    if (p.mode != MODE_GCM) {
        uint8_t calc[EVP_MAX_MD_SIZE]; size_t cl;
        hmac_compute(p.hash, kh, khlen,
                     in, (size_t)(tag - in),             /* header | salt      */
                     iv, ivlen + (size_t)ctlen,          /* iv | ciphertext    */
                     calc, &cl);
        int bad = (cl != taglen) || CRYPTO_memcmp(calc, tag, taglen) != 0;
        OPENSSL_cleanse(calc, sizeof calc);
        if (bad) {
            OPENSSL_cleanse(ke, sizeof ke); OPENSSL_cleanse(kh, sizeof kh);
            die("HMAC verification FAILED - wrong password or data tampered; not decrypting");
        }
        if (verbose) fprintf(stderr, "HMAC verified OK\n");
    }

    /* ---- Step 2: decrypt ---- */
    uint8_t *out = malloc((size_t)ctlen + 64);
    if (!out) die("out of memory");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) die("EVP_CIPHER_CTX_new");
    int len = 0;
    size_t ptlen = 0;

    if (p.mode == MODE_GCM) {
        if (EVP_DecryptInit_ex(ctx, ciph, NULL, NULL, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)ivlen, NULL) != 1 ||
            EVP_DecryptInit_ex(ctx, NULL, NULL, ke, iv) != 1 ||
            EVP_DecryptUpdate(ctx, NULL, &len, in, HDR_LEN + SALT_LEN) != 1)
            die("DecryptInit (GCM)");
    } else {
        if (EVP_DecryptInit_ex(ctx, ciph, NULL, ke, iv) != 1) die("DecryptInit");
    }
    for (size_t off = 0; off < (size_t)ctlen; ) {
        size_t n = (size_t)ctlen - off < CHUNK ? (size_t)ctlen - off : CHUNK;
        if (EVP_DecryptUpdate(ctx, out + ptlen, &len, ct + off, (int)n) != 1) die("DecryptUpdate");
        ptlen += (size_t)len;
        off += n;
    }
    if (p.mode == MODE_GCM) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, (void *)tag) != 1) die("set tag");
    }
    if (EVP_DecryptFinal_ex(ctx, out + ptlen, &len) != 1) {
        /* GCM: tag mismatch => plaintext is not released. CBC: bad padding
         * cannot happen after a valid HMAC unless the implementation is broken. */
        OPENSSL_cleanse(out, ctlen);
        free(out);
        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(ke, sizeof ke); OPENSSL_cleanse(kh, sizeof kh);
        die(p.mode == MODE_GCM
            ? "GCM tag verification FAILED - wrong password or data tampered; output discarded"
            : "decryption failed");
    }
    ptlen += (size_t)len;
    if (p.mode == MODE_GCM && verbose) fprintf(stderr, "GCM tag verified OK\n");
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(ke, sizeof ke);
    OPENSSL_cleanse(kh, sizeof kh);
    *outlen = ptlen;
    return out;
}

/* ------------------------------------------------------------------ */
/* Hash command                                                       */
/* ------------------------------------------------------------------ */
static void do_hash(int hash, const uint8_t *data, size_t len)
{
    uint8_t out[EVP_MAX_MD_SIZE]; unsigned int ol;
    if (EVP_Digest(data, len, out, &ol, md_of(hash), NULL) != 1) die("digest");
    hexprint(stdout, out, ol);
    printf("\n");
}

/* ------------------------------------------------------------------ */
/* Benchmark                                                          */
/* ------------------------------------------------------------------ */
static double now_ms(void)
{
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER c;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)freq.QuadPart;
#else
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
#endif
}
static void do_bench(void)
{
    const uint32_t counts[] = { 10000, 100000, 210000, 300000, 600000, 1000000, 2000000 };
    const uint8_t salt[SALT_LEN] = { 0 };
    uint8_t out[64];
    printf("PBKDF2 benchmark (password \"benchmark\", 16-byte salt, single core)\n");
    printf("%-12s %14s %14s\n", "iterations", "SHA-256 (ms)", "SHA-512 (ms)");
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        double t0 = now_ms();
        pbkdf2((const uint8_t *)"benchmark", 9, salt, SALT_LEN, counts[i], EVP_sha256(), out, 32);
        double t1 = now_ms();
        pbkdf2((const uint8_t *)"benchmark", 9, salt, SALT_LEN, counts[i], EVP_sha512(), out, 64);
        double t2 = now_ms();
        printf("%-12u %14.1f %14.1f%s\n", counts[i], t1 - t0, t2 - t1,
               counts[i] == DEFAULT_ITERS ? "   <- default" : "");
    }
}

/* ------------------------------------------------------------------ */
/* CLI                                                                */
/* ------------------------------------------------------------------ */
static void usage(void)
{
    fprintf(stderr,
"usage: encutil <command> [options]\n"
"commands:\n"
"  encrypt   -in FILE | -text STR   [-out FILE] [-c aes128|aes256|3des] [-m cbc|gcm]\n"
"            [-H sha256|sha512] [-i ITER] [-p PASSWORD]\n"
"  decrypt   -in FILE [-out FILE|-] [-p PASSWORD] [-v]\n"
"  hash      -in FILE | -text STR   [-H sha256|sha512]\n"
"  info      -in FILE                 (print header metadata)\n"
"  bench                              (PBKDF2 timing table)\n"
"defaults: -c aes256 -m gcm -H sha256 -i %d; -out defaults to FILE.enc / FILE.dec\n"
"          -in - reads stdin; -out - writes stdout; password prompted if -p omitted\n"
"          (or set ENCUTIL_PASSWORD). Input file is never overwritten.\n", DEFAULT_ITERS);
    exit(2);
}

/* Turn terminal echo off (on = 0) or back on (on = 1).
 * Returns 1 if stdin is an interactive console/terminal, 0 otherwise. */
#ifdef _WIN32
static int set_echo(int on)
{
    static DWORD saved;
    static int have_saved = 0;
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    if (h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &mode)) return 0;  /* not a console */
    if (!on) {
        saved = mode; have_saved = 1;
        SetConsoleMode(h, mode & ~(DWORD)ENABLE_ECHO_INPUT);
    } else if (have_saved) {
        SetConsoleMode(h, saved);
    }
    return 1;
}
#else
static int set_echo(int on)
{
    static struct termios saved;
    static int have_saved = 0;
    if (!isatty(STDIN_FILENO)) return 0;
    if (!on) {
        struct termios t;
        if (tcgetattr(STDIN_FILENO, &saved) != 0) return 0;
        have_saved = 1;
        t = saved;
        t.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &t);
    } else if (have_saved) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    }
    return 1;
}
#endif

static void read_line(char *buf, size_t n)
{
    if (!fgets(buf, (int)n, stdin)) { set_echo(1); die("no password"); }
    buf[strcspn(buf, "\r\n")] = 0;   /* strip LF and Windows CR */
}

static char *prompt_password(int confirm)
{
    static char buf[512], buf2[512];
    int tty = set_echo(0);
    fprintf(stderr, "Password: ");
    read_line(buf, sizeof buf);
    if (confirm) {
        fprintf(stderr, "\nConfirm: ");
        read_line(buf2, sizeof buf2);
        if (strcmp(buf, buf2) != 0) { set_echo(1); die("passwords do not match"); }
        OPENSSL_cleanse(buf2, sizeof buf2);
    }
    if (tty) { set_echo(1); fprintf(stderr, "\n"); }
    return buf;
}

static void do_info(const uint8_t *in, size_t inlen)
{
    if (inlen < HDR_LEN || memcmp(in, MAGIC, 4) != 0) die("not an encutil file");
    if (in[4] != FORMAT_VERSION) die("unsupported format version");
    if (!cipher_of(in[5], in[6]) || (in[7] != HASH_SHA256 && in[7] != HASH_SHA512)) die("unknown algorithm in header");
    if (inlen < (size_t)HDR_LEN + in[12] + in[14] + in[13]) die("truncated file");
    int c = in[5], m = in[6], h = in[7];
    const uint8_t *salt = in + HDR_LEN, *tag = salt + in[12], *iv = tag + in[14];
    printf("format version : %u\n", in[4]);
    printf("cipher         : %s\n", cipher_name(c));
    printf("mode           : %s\n", mode_name(m));
    printf("hash           : %s\n", md_name_of(h));
    printf("iterations     : %u\n", get32(in + 8));
    printf("salt_len       : %u   salt : ", in[12]); hexprint(stdout, salt, in[12]); printf("\n");
    printf("tag_len        : %u   %s : ", in[14], m == MODE_GCM ? "gcm tag" : "hmac"); hexprint(stdout, tag, in[14]); printf("\n");
    printf("iv_len         : %u   iv   : ", in[13]); hexprint(stdout, iv, in[13]); printf("\n");
    printf("ciphertext_len : %llu\n", (unsigned long long)get64(in + 16));
    printf("file_len       : %zu\n", inlen);
    printf("layout         : header[0..%d] salt[%d..%d] tag[%d..%d] iv[%d..%d] ciphertext[%d..%zu]\n",
           HDR_LEN - 1, HDR_LEN, HDR_LEN + in[12] - 1,
           HDR_LEN + in[12], HDR_LEN + in[12] + in[14] - 1,
           HDR_LEN + in[12] + in[14], HDR_LEN + in[12] + in[14] + in[13] - 1,
           HDR_LEN + in[12] + in[14] + in[13], inlen - 1);
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    /* Windows opens stdio in text mode: it would rewrite \n as \r\n and stop
     * reading at byte 0x1A, corrupting ciphertext piped through -in - / -out -. */
    _setmode(_fileno(stdin),  _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (argc < 2) usage();
    const char *cmd = argv[1];
    const char *in = NULL, *out = NULL, *text = NULL, *pw = getenv("ENCUTIL_PASSWORD");
    struct params p = { .cipher = CIPHER_AES256, .mode = MODE_GCM, .hash = HASH_SHA256,
                        .iterations = DEFAULT_ITERS };
    int verbose = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if      (!strcmp(a, "-in")   && v) in = argv[++i];
        else if (!strcmp(a, "-out")  && v) out = argv[++i];
        else if (!strcmp(a, "-text") && v) text = argv[++i];
        else if (!strcmp(a, "-p")    && v) pw = argv[++i];
        else if (!strcmp(a, "-v")) verbose = 1;
        else if (!strcmp(a, "-i") && v) {
            long long n = atoll(argv[++i]);
            if (n < 1000 || n > 0x7fffffffLL) die("-i must be between 1000 and 2147483647");
            p.iterations = (uint32_t)n;
        }
        else if (!strcmp(a, "-c") && v) {
            ++i;
            if      (!strcmp(argv[i], "aes128")) p.cipher = CIPHER_AES128;
            else if (!strcmp(argv[i], "aes256")) p.cipher = CIPHER_AES256;
            else if (!strcmp(argv[i], "3des"))   p.cipher = CIPHER_3DES;
            else die("unknown cipher");
        }
        else if (!strcmp(a, "-m") && v) {
            ++i;
            if      (!strcmp(argv[i], "cbc")) p.mode = MODE_CBC_HMAC;
            else if (!strcmp(argv[i], "gcm")) p.mode = MODE_GCM;
            else die("unknown mode");
        }
        else if (!strcmp(a, "-H") && v) {
            ++i;
            if      (!strcmp(argv[i], "sha256")) p.hash = HASH_SHA256;
            else if (!strcmp(argv[i], "sha512")) p.hash = HASH_SHA512;
            else die("unknown hash");
        }
        else usage();
    }

    if (!strcmp(cmd, "bench")) { do_bench(); return 0; }

    if (!strcmp(cmd, "hash")) {
        size_t n; uint8_t *d;
        if (text) { d = (uint8_t *)text; n = strlen(text); }
        else if (in) d = read_all(in, &n);
        else usage();
        do_hash(p.hash, d, n);
        if (!text) free(d);
        return 0;
    }

    if (!strcmp(cmd, "info")) {
        if (!in) usage();
        size_t n; uint8_t *d = read_all(in, &n);
        do_info(d, n); free(d);
        return 0;
    }

    if (!strcmp(cmd, "encrypt")) {
        if (p.cipher == CIPHER_3DES && p.mode == MODE_GCM) die("3DES does not support GCM; use -m cbc");
        size_t n; uint8_t *d;
        if (text) { d = (uint8_t *)text; n = strlen(text); }
        else if (in) d = read_all(in, &n);
        else usage();
        char outbuf[4096];
        if (!out) {
            if (!in || !strcmp(in, "-")) out = "-";
            else { snprintf(outbuf, sizeof outbuf, "%s.enc", in); out = outbuf; }
        }
        if (in && strcmp(in, "-") && !strcmp(in, out)) die("refusing to overwrite input file");
        if (!pw) pw = prompt_password(1);
        if (!*pw) die("empty password not allowed");
        size_t ol; uint8_t *o = encrypt_buf(&p, pw, d, n, &ol);
        write_all(out, o, ol);
        if (strcmp(out, "-"))
            fprintf(stderr, "encrypted %zu bytes -> %s (%zu bytes) [%s/%s/%s, %u iters]\n",
                    n, out, ol, cipher_name(p.cipher), mode_name(p.mode), md_name_of(p.hash), p.iterations);
        free(o);
        if (!text) { OPENSSL_cleanse(d, n); free(d); }
        return 0;
    }

    if (!strcmp(cmd, "decrypt")) {
        if (!in) usage();
        size_t n; uint8_t *d = read_all(in, &n);
        char outbuf[4096];
        if (!out) {
            if (!strcmp(in, "-")) out = "-";
            else {
                size_t l = strlen(in);
                if (l > 4 && !strcmp(in + l - 4, ".enc")) snprintf(outbuf, sizeof outbuf, "%.*s.dec", (int)(l - 4), in);
                else snprintf(outbuf, sizeof outbuf, "%s.dec", in);
                out = outbuf;
            }
        }
        if (strcmp(in, "-") && !strcmp(in, out)) die("refusing to overwrite input file");
        if (!pw) pw = prompt_password(0);
        if (!*pw) die("empty password not allowed");
        size_t ol; uint8_t *o = decrypt_buf(pw, d, n, &ol, verbose);
        write_all(out, o, ol);
        if (strcmp(out, "-")) fprintf(stderr, "decrypted %zu bytes -> %s\n", ol, out);
        OPENSSL_cleanse(o, ol); free(o); free(d);
        return 0;
    }
    usage();
}
