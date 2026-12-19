/* $OpenBSD: kexc448.c, … */
/*
 * Copyright (c) 2026 zer0def.  All rights reversed.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "includes.h"

#if defined(WITH_OPENSSL)
#include <sys/types.h>

#include <stdio.h>
#include <string.h>
#include <signal.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "ssherr.h"

#define fail448(var, reason, label) { var = reason; goto label; }

void  //int
kexc448_keygen(u_char key[CURVE448_SIZE], u_char pub[CURVE448_SIZE])
{
	EVP_PKEY *pk = NULL; EVP_PKEY_CTX *ctx = NULL;
	size_t len = CURVE448_SIZE; int r = 0;

	if ((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL)) == NULL) fail448(r, SSH_ERR_ALLOC_FAIL, out);
	if (EVP_PKEY_keygen_init(ctx) <= 0) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);
	if (EVP_PKEY_keygen(ctx, &pk) <= 0) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);

	if (EVP_PKEY_get_raw_private_key(pk, key, &len) != 1 && len != CURVE448_SIZE) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);

	len = CURVE448_SIZE;
	if (EVP_PKEY_get_raw_public_key(pk, pub, &len) != 1 && len != CURVE448_SIZE) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);

out:
	EVP_PKEY_free(pk); EVP_PKEY_CTX_free(ctx);
	//return r;
}

int
kexc448_shared_key_ext(const u_char key[CURVE448_SIZE],
		const u_char pub[CURVE448_SIZE], struct sshbuf *out, int raw)
{
	u_char shared_key[CURVE448_SIZE], zero[CURVE448_SIZE]; int r;
	EVP_PKEY *pk = NULL, *peer = NULL; EVP_PKEY_CTX *ctx = NULL;
	size_t klen = CURVE448_SIZE;

	if ((pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, key, CURVE448_SIZE)) == NULL) fail448(r, SSH_ERR_INVALID_FORMAT, out);
	if ((peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X448, NULL, pub, CURVE448_SIZE)) == NULL) fail448(r, SSH_ERR_INVALID_FORMAT, out);

	if ((ctx = EVP_PKEY_CTX_new(pk, NULL)) == NULL) fail448(r, SSH_ERR_INTERNAL_ERROR, out);
	if (EVP_PKEY_derive_init(ctx) != 1) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);
	if (EVP_PKEY_derive_set_peer(ctx, peer) != 1) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);
	/*
	if (EVP_PKEY_derive(ctx, NULL, &klen) != 1 && klen != CURVE448_SIZE) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);
	if ((shared_key = OPENSSL_malloc(CURVE448_SIZE)) == NULL) fail448(r, SSH_ERR_ALLOC_FAIL, out);
	*/
	if (EVP_PKEY_derive(ctx, shared_key, &klen) != 1 /*&& klen != CURVE448_SIZE*/) fail448(r, SSH_ERR_LIBCRYPTO_ERROR, out);

	/*
	// Check for all-zero shared secret
	explicit_bzero(zero, CURVE448_SIZE);
	if (timingsafe_bcmp(zero, shared_key, CURVE448_SIZE) == 0) fail448(r, SSH_ERR_KEY_INVALID_EC_VALUE, out);
	*/

#ifdef DEBUG_KEXECDH
	dump_digest("shared secret 448", shared_key, CURVE448_SIZE);
#endif
	int (*put)(struct sshbuf*, const void*, size_t) = raw ? sshbuf_put : sshbuf_put_bignum2_bytes;
	r = put(out, shared_key, CURVE448_SIZE);

out:
	//OPENSSL_free(shared_key);
	EVP_PKEY_free(pk); EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ctx);
	explicit_bzero(shared_key, CURVE448_SIZE);
	return r;
}

int
kexc448_shared_key(const u_char key[CURVE448_SIZE],
    const u_char pub[CURVE448_SIZE], struct sshbuf *out)
{
	return kexc448_shared_key_ext(key, pub, out, 0);
}

int
kex_c448_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL; u_char *cp = NULL; int r;

	if ((buf = sshbuf_new()) == NULL) return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_reserve(buf, CURVE448_SIZE, &cp)) != 0) goto out;

	kexc448_keygen(kex->c448_client_key, cp);
	//if ((r = kexc448_keygen(kex->c448_client_key, cp)) < 0) goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("client public key c448:", cp, CURVE448_SIZE);
#endif
	kex->client_pub = buf;
	buf = NULL;
out:
	sshbuf_free(buf);
	return r;
}

int
kex_c448_enc(struct kex *kex, const struct sshbuf *client_blob,
		struct sshbuf **server_blobp, struct sshbuf **shared_secretp)
{
	struct sshbuf *server_blob = NULL, *buf = NULL;
	const u_char *client_pub; int r;
	u_char server_key[CURVE448_SIZE], *server_pub;

	*server_blobp = NULL; *shared_secretp = NULL;

	if (sshbuf_len(client_blob) != CURVE448_SIZE) fail448(r, SSH_ERR_SIGNATURE_INVALID, out);
	client_pub = sshbuf_ptr(client_blob);
#ifdef DEBUG_KEXECDH
	dump_digest("client public key 448:", client_pub, CURVE448_SIZE);
#endif

	/* allocate space for encrypted KEM key and ECDH pub key */
	if ((server_blob = sshbuf_new()) == NULL) fail448(r, SSH_ERR_ALLOC_FAIL, out);
	if ((r = sshbuf_reserve(server_blob, CURVE448_SIZE, &server_pub)) != 0) goto out;

	kexc448_keygen(server_key, server_pub);
	//if ((r = kexc448_keygen(server_key, server_pub)) < 0) goto out;

	/* allocate shared secret */
	if ((buf = sshbuf_new()) == NULL) fail448(r, SSH_ERR_ALLOC_FAIL, out);
	if ((r = kexc448_shared_key_ext(server_key, client_pub, buf, 0)) < 0) goto out;

#ifdef DEBUG_KEXECDH
	dump_digest("server public key 448:", server_pub, CURVE448_SIZE);
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	*server_blobp = server_blob; *shared_secretp = buf;

	server_blob = NULL; buf = NULL;
out:
	explicit_bzero(server_key, sizeof(server_key));
	sshbuf_free(server_blob); sshbuf_free(buf);
	return r;
}

int
kex_c448_dec(struct kex *kex, const struct sshbuf *server_blob,
		struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL; const u_char *server_pub; int r;

	*shared_secretp = NULL;

	if (sshbuf_len(server_blob) != CURVE448_SIZE) fail448(r, SSH_ERR_SIGNATURE_INVALID, out);
	server_pub = sshbuf_ptr(server_blob);
#ifdef DEBUG_KEXECDH
	dump_digest("server public key c448:", server_pub, CURVE448_SIZE);
#endif
	/* shared secret */
	if ((buf = sshbuf_new()) == NULL) fail448(r, SSH_ERR_ALLOC_FAIL, out);
	if ((r = kexc448_shared_key_ext(kex->c448_client_key, server_pub, buf, 0)) < 0) goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	*shared_secretp = buf;
	buf = NULL;
out:
	sshbuf_free(buf);
	return r;
}
#endif /* defined(WITH_OPENSSL) */
