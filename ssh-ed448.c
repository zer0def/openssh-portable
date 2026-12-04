/*
 * Copyright (c) 2026 Mikhail Svarycheuski <mikhail@zeptobars.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "includes.h"

#if defined(WITH_OPENSSL) && defined(WITH_ED448)

#include <sys/types.h>

#include <openssl/evp.h>

#include <string.h>
#include <stdarg.h>

#include "log.h"
#include "sshbuf.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "ssherr.h"
#include "ssh.h"

static void
ssh_ed448_cleanup(struct sshkey *k)
{
	EVP_PKEY_free(k->pkey);
	k->pkey = NULL;
}

static int
ssh_ed448_equal(const struct sshkey *a, const struct sshkey *b)
{
	if (a->pkey == NULL || b->pkey == NULL)
		return 0;
	return EVP_PKEY_cmp(a->pkey, b->pkey) == 1;
}

static int
ssh_ed448_serialize_public(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	u_char blob[ED448_PK_SZ];
	size_t len = sizeof(blob);

	if (key->pkey == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if (!EVP_PKEY_get_raw_public_key(key->pkey, blob, &len))
		return SSH_ERR_LIBCRYPTO_ERROR;
	if (len != ED448_PK_SZ)
		return SSH_ERR_INVALID_FORMAT;
	return sshbuf_put_string(b, blob, ED448_PK_SZ);
}

static int
ssh_ed448_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	u_char *pk = NULL;
	size_t len = 0;
	int r;

	if ((r = sshbuf_get_string(b, &pk, &len)) != 0)
		return r;
	if (len != ED448_PK_SZ) {
		freezero(pk, len);
		return SSH_ERR_INVALID_FORMAT;
	}
	EVP_PKEY_free(key->pkey);
	key->pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, NULL,
	    pk, ED448_PK_SZ);
	freezero(pk, len);
	if (key->pkey == NULL)
		return SSH_ERR_LIBCRYPTO_ERROR;
	return 0;
}

static int
ssh_ed448_serialize_private(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	u_char blob[ED448_PK_SZ], privblob[ED448_SK_SZ];
	size_t len;
	int r;

	if (key->pkey == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	len = sizeof(blob);
	if (!EVP_PKEY_get_raw_public_key(key->pkey, blob, &len))
		return SSH_ERR_LIBCRYPTO_ERROR;
	if (len != ED448_PK_SZ)
		return SSH_ERR_INVALID_FORMAT;
	len = sizeof(privblob);
	if (!EVP_PKEY_get_raw_private_key(key->pkey, privblob, &len)) {
		explicit_bzero(privblob, sizeof(privblob));
		return SSH_ERR_LIBCRYPTO_ERROR;
	}
	if (len != ED448_SK_SZ) {
		explicit_bzero(privblob, sizeof(privblob));
		return SSH_ERR_INVALID_FORMAT;
	}
	r = sshbuf_put_string(b, blob, ED448_PK_SZ);
	if (r == 0)
		r = sshbuf_put_string(b, privblob, len);
	explicit_bzero(privblob, sizeof(privblob));
	return r;
}

static int
ssh_ed448_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	int r;
	size_t pklen = 0, sklen = 0;
	u_char *pk = NULL, *sk = NULL;

	if ((r = sshbuf_get_string(b, &pk, &pklen)) != 0)
		goto out;
	if ((r = sshbuf_get_string(b, &sk, &sklen)) != 0)
		goto out;
	if (pklen != ED448_PK_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	/* Accept raw seed (57) or seed||pubkey (114, PuTTY format) */
	if (sklen != ED448_SK_SZ && sklen != ED448_SK_SZ + ED448_PK_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	EVP_PKEY_free(key->pkey);
	key->pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL,
	    sk, ED448_SK_SZ);
	if (key->pkey == NULL) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	/* success */
	r = 0;
 out:
	freezero(pk, pklen);
	freezero(sk, sklen);
	return r;
}

static int
ssh_ed448_generate(struct sshkey *k, int bits)
{
	EVP_PKEY_CTX *ctx = NULL;
	int ret = SSH_ERR_LIBCRYPTO_ERROR;

	if ((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL)) == NULL ||
	    EVP_PKEY_keygen_init(ctx) <= 0 ||
	    EVP_PKEY_keygen(ctx, &k->pkey) <= 0)
		goto out;
	ret = 0;
 out:
	EVP_PKEY_CTX_free(ctx);
	return ret;
}

static int
ssh_ed448_copy_public(const struct sshkey *from, struct sshkey *to)
{
	u_char blob[ED448_PK_SZ];
	size_t len = sizeof(blob);

	if (from->pkey == NULL)
		return 0;
	if (!EVP_PKEY_get_raw_public_key(from->pkey, blob, &len))
		return SSH_ERR_LIBCRYPTO_ERROR;
	if (len != ED448_PK_SZ)
		return SSH_ERR_INVALID_FORMAT;
	EVP_PKEY_free(to->pkey);
	to->pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, NULL,
	    blob, len);
	if (to->pkey == NULL)
		return SSH_ERR_LIBCRYPTO_ERROR;
	return 0;
}

static int
ssh_ed448_sign(struct sshkey *key,
    u_char **sigp, size_t *lenp,
    const u_char *data, size_t datalen,
    const char *alg, const char *sk_provider, const char *sk_pin, u_int compat)
{
	EVP_MD_CTX *ctx = NULL;
	u_char sigblob[ED448_SIG_SZ];
	size_t slen = sizeof(sigblob), len;
	int r;
	struct sshbuf *b = NULL;

	if (lenp != NULL)
		*lenp = 0;
	if (sigp != NULL)
		*sigp = NULL;

	if (key == NULL || key->pkey == NULL ||
	    sshkey_type_plain(key->type) != KEY_ED448)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((ctx = EVP_MD_CTX_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, key->pkey) != 1 ||
	    EVP_DigestSign(ctx, sigblob, &slen, data, datalen) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	/* encode signature */
	if ((b = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put_cstring(b, "ssh-ed448")) != 0 ||
	    (r = sshbuf_put_string(b, sigblob, slen)) != 0)
		goto out;
	len = sshbuf_len(b);
	if (sigp != NULL) {
		if ((*sigp = malloc(len)) == NULL) {
			r = SSH_ERR_ALLOC_FAIL;
			goto out;
		}
		memcpy(*sigp, sshbuf_ptr(b), len);
	}
	if (lenp != NULL)
		*lenp = len;
	/* success */
	r = 0;
 out:
	explicit_bzero(sigblob, sizeof(sigblob));
	EVP_MD_CTX_free(ctx);
	sshbuf_free(b);
	return r;
}

static int
ssh_ed448_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen,
    const u_char *data, size_t dlen, const char *alg, u_int compat,
    struct sshkey_sig_details **detailsp)
{
	EVP_MD_CTX *ctx = NULL;
	struct sshbuf *b = NULL;
	char *ktype = NULL;
	const u_char *sigblob;
	size_t len;
	int r;

	if (key == NULL || key->pkey == NULL ||
	    sshkey_type_plain(key->type) != KEY_ED448 ||
	    sig == NULL || siglen == 0)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_get_cstring(b, &ktype, NULL)) != 0 ||
	    (r = sshbuf_get_string_direct(b, &sigblob, &len)) != 0)
		goto out;
	if (strcmp("ssh-ed448", ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}
	if (len != ED448_SIG_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((ctx = EVP_MD_CTX_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key->pkey) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if (EVP_DigestVerify(ctx, sigblob, len, data, dlen) != 1) {
		debug2_f("EVP_DigestVerify failed");
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	/* success */
	r = 0;
 out:
	EVP_MD_CTX_free(ctx);
	sshbuf_free(b);
	free(ktype);
	return r;
}

static const struct sshkey_impl_funcs sshkey_ed448_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_ed448_cleanup,
	/* .equal = */		ssh_ed448_equal,
	/* .ssh_serialize_public = */ ssh_ed448_serialize_public,
	/* .ssh_deserialize_public = */ ssh_ed448_deserialize_public,
	/* .ssh_serialize_private = */ ssh_ed448_serialize_private,
	/* .ssh_deserialize_private = */ ssh_ed448_deserialize_private,
	/* .generate = */	ssh_ed448_generate,
	/* .copy_public = */	ssh_ed448_copy_public,
	/* .sign = */		ssh_ed448_sign,
	/* .verify = */		ssh_ed448_verify,
};

const struct sshkey_impl sshkey_ed448_impl = {
	/* .name = */		"ssh-ed448",
	/* .shortname = */	"ED448",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_ED448,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	448,
	/* .funcs = */		&sshkey_ed448_funcs,
};

const struct sshkey_impl sshkey_ed448_cert_impl = {
	/* .name = */		"ssh-ed448-cert-v01@openssh.com",
	/* .shortname = */	"ED448-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_ED448_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	448,
	/* .funcs = */		&sshkey_ed448_funcs,
};

#endif /* WITH_OPENSSL && WITH_ED448 */
