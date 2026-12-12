/* SPDX-License-Identifier: GPL-2.0-or-later */
/* RFC draft-ietf-sshm-composite-sigs: verification only. The fixed input is
 * public key || signature || SHA-512(SSH signature payload). No private keys,
 * network, parsing of SSH packets or signing operations in this helper. */
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
static int composite_verify(void) {
  unsigned char bytes[1344+2484+64];
  size_t done=0;
  while(done<sizeof(bytes)){
    ssize_t n=read(STDIN_FILENO,bytes+done,sizeof(bytes)-done);
    if(n<0&&errno==EINTR)continue;
    if(n<=0)return 1;
    done+=(size_t)n;
  }
  static char label[]="COMPSIG-MLDSA44-Ed25519-SHA512";
  static const char prefix[]="CompositeAlgorithmSignatures2025";
  unsigned char msg[sizeof(prefix)-1+sizeof(label)+64];
  memcpy(msg,prefix,sizeof(prefix)-1);
  memcpy(msg+sizeof(prefix)-1,label,sizeof(label)); /* NUL is empty ctx length */
  memcpy(msg+sizeof(msg)-64,bytes+1344+2484,64);
  OSSL_PARAM params[]={OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,label,sizeof(label)-1),OSSL_PARAM_END};
  EVP_PKEY *ed=EVP_PKEY_new_raw_public_key_ex(NULL,"ED25519",NULL,bytes+1312,32);
  EVP_PKEY *pq=EVP_PKEY_new_raw_public_key_ex(NULL,"ML-DSA-44",NULL,bytes,1312);
  EVP_MD_CTX *ctx=EVP_MD_CTX_new();
  int ok=ctx && ed && pq &&
    EVP_DigestVerifyInit_ex(ctx,NULL,NULL,NULL,NULL,ed,NULL)==1 &&
    EVP_DigestVerify(ctx,bytes+1344+2420,64,msg,sizeof(msg))==1 &&
    EVP_MD_CTX_reset(ctx)==1 &&
    EVP_DigestVerifyInit_ex(ctx,NULL,NULL,NULL,NULL,pq,params)==1 &&
    EVP_DigestVerify(ctx,bytes+1344,2420,msg,sizeof(msg))==1;
  EVP_MD_CTX_free(ctx); EVP_PKEY_free(pq); EVP_PKEY_free(ed);
  return ok?0:1;
}
