/** @file
  OneCrypto v2.0 DXE boot-services ABI. Slots are append-only; never reorder.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef ONE_CRYPTO_V2_H_
#define ONE_CRYPTO_V2_H_

#include <Library/AgileCryptLib.h>

#define ONE_CRYPTO_V2_REVISION  0x00020000U

extern EFI_GUID  gOneCryptoV2ProtocolGuid;

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_GET_PROVIDER_VERSION_STRING)(
  OUT    CHAR8  *Buffer OPTIONAL,
  IN OUT UINTN  *BufferSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_GET_OPERATIONS)(
  OUT UINT64  *Operations
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_GET_OPERATION_CAPABILITIES)(
  IN  UINT64                     Operation,
  OUT AGILE_CRYPT_OP_CAPABILITY  **Capabilities,
  OUT UINTN                      *CapabilityCount
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_GET_HASH_ALGORITHMS)(
  OUT    EFI_GUID  *Algorithms OPTIONAL,
  IN OUT UINTN     *AlgorithmCount
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_GET_DIGEST_SIZE)(
  IN  CONST EFI_GUID  *HashAlgorithm,
  OUT UINTN           *DigestSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_NEW)(
  IN  CONST EFI_GUID            *HashAlgorithm,
  OUT AGILE_CRYPT_HASH_CONTEXT  **Context
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_DUPLICATE)(
  IN  CONST AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT AGILE_CRYPT_HASH_CONTEXT        **NewContext
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_UPDATE)(
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_FINAL)(
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT    VOID                      *Digest      OPTIONAL,
  IN OUT UINTN                     *DigestSize
  );

typedef
VOID
(EFIAPI *ONE_CRYPTO_V2_HASH_FREE)(
  IN AGILE_CRYPT_HASH_CONTEXT  *Context  OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HASH_ALL)(
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Data        OPTIONAL,
  IN     UINTN           DataSize,
  OUT    VOID            *Digest      OPTIONAL,
  IN OUT UINTN           *DigestSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HMAC_NEW)(
  IN  CONST EFI_GUID            *HashAlgorithm,
  IN  CONST VOID                *Key,
  IN  UINTN                     KeySize,
  OUT AGILE_CRYPT_HMAC_CONTEXT  **Context
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HMAC_DUPLICATE)(
  IN  CONST AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT AGILE_CRYPT_HMAC_CONTEXT        **NewContext
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HMAC_UPDATE)(
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HMAC_FINAL)(
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT    VOID                      *Mac      OPTIONAL,
  IN OUT UINTN                     *MacSize
  );

typedef
VOID
(EFIAPI *ONE_CRYPTO_V2_HMAC_FREE)(
  IN AGILE_CRYPT_HMAC_CONTEXT  *Context  OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_HKDF)(
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Ikm,
  IN  UINTN           IkmSize,
  IN  CONST VOID      *Salt      OPTIONAL,
  IN  UINTN           SaltSize,
  IN  CONST VOID      *Info      OPTIONAL,
  IN  UINTN           InfoSize,
  OUT VOID            *Okm,
  IN  UINTN           OkmSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_PBKDF2)(
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Password,
  IN  UINTN           PasswordSize,
  IN  CONST VOID      *Salt,
  IN  UINTN           SaltSize,
  IN  UINTN           IterationCount,
  OUT VOID            *DerivedKey,
  IN  UINTN           DerivedKeySize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_GET_RANDOM_BYTES)(
  OUT VOID   *Buffer,
  IN  UINTN  BufferSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_AEAD_ENCRYPT)(
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad            OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Plaintext      OPTIONAL,
  IN  UINTN           PlaintextSize,
  OUT VOID            *Ciphertext     OPTIONAL,
  OUT VOID            *Tag,
  IN  UINTN           TagSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_AEAD_DECRYPT)(
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad             OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Ciphertext      OPTIONAL,
  IN  UINTN           CiphertextSize,
  IN  CONST VOID      *Tag,
  IN  UINTN           TagSize,
  OUT VOID            *Plaintext       OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_CMS_VERIFY)(
  IN  CONST VOID                        *SignedData,
  IN  UINTN                             SignedDataSize,
  IN  CONST VOID                        *DetachedContent      OPTIONAL,
  IN  UINTN                             DetachedContentSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT VOID                              **AttachedContent     OPTIONAL,
  OUT UINTN                             *AttachedContentSize  OPTIONAL,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain         OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_CMS_GET_CERTIFICATE_BY_TBS_DIGEST)(
  IN OUT AGILE_CRYPT_CERTIFICATE_CACHE  **Cache  OPTIONAL,
  IN  CONST VOID                   *SignedData,
  IN  UINTN                        SignedDataSize,
  IN  CONST EFI_GUID               *HashAlgorithm,
  IN  CONST VOID                   *TbsDigest,
  IN  UINTN                        TbsDigestSize,
  OUT AGILE_CRYPT_CERTIFICATE      *Certificate
  );

typedef
VOID
(EFIAPI *ONE_CRYPTO_V2_FREE_CERTIFICATE_CACHE)(
  IN AGILE_CRYPT_CERTIFICATE_CACHE  *Cache  OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_CMS_ENCRYPT)(
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipients,
  IN  UINTN                          RecipientCount,
  IN  CONST EFI_GUID                 *ContentEncryption  OPTIONAL,
  IN  CONST VOID                     *Content,
  IN  UINTN                          ContentSize,
  OUT VOID                           **EnvelopedData,
  OUT UINTN                          *EnvelopedDataSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_CMS_DECRYPT)(
  IN  CONST VOID                     *EnvelopedData,
  IN  UINTN                          EnvelopedDataSize,
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *PrivateKey,
  IN  UINTN                          PrivateKeySize,
  OUT VOID                           **Content,
  OUT UINTN                          *ContentSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_AUTHENTICODE_GET_HASH_ALGORITHM)(
  IN  CONST VOID  *AuthData,
  IN  UINTN       AuthDataSize,
  OUT EFI_GUID    *HashAlgorithm
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_AUTHENTICODE_VERIFY)(
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST VOID                        *ImageHash,
  IN  UINTN                             ImageHashSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain  OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_AUTHENTICODE_VERIFY_TIMESTAMP)(
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT EFI_TIME                          *SigningTime
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_X509_GET_TBS_DIGEST)(
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  IN     CONST EFI_GUID                 *HashAlgorithm,
  OUT    VOID                           *Digest,
  IN OUT UINTN                          *DigestSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_X509_GET_COMMON_NAME)(
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  OUT    CHAR8                          *CommonName      OPTIONAL,
  IN OUT UINTN                          *CommonNameSize
  );

typedef
EFI_STATUS
(EFIAPI *ONE_CRYPTO_V2_X509_CHECK_PUBLIC_KEY)(
  IN CONST AGILE_CRYPT_CERTIFICATE  *Certificate
  );

typedef
VOID
(EFIAPI *ONE_CRYPTO_V2_FREE)(
  IN VOID  *Buffer  OPTIONAL
  );

typedef
VOID
(EFIAPI *ONE_CRYPTO_V2_FREE_CERTIFICATE_CHAIN)(
  IN AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain  OPTIONAL
  );

typedef struct {
  UINT32  Revision;
  UINT32  Size;
  ONE_CRYPTO_V2_GET_PROVIDER_VERSION_STRING           GetProviderVersionString;
  ONE_CRYPTO_V2_GET_OPERATIONS                        GetOperations;
  ONE_CRYPTO_V2_GET_OPERATION_CAPABILITIES            GetOperationCapabilities;
  ONE_CRYPTO_V2_GET_HASH_ALGORITHMS                   GetHashAlgorithms;
  ONE_CRYPTO_V2_HASH_GET_DIGEST_SIZE                  HashGetDigestSize;
  ONE_CRYPTO_V2_HASH_NEW                              HashNew;
  ONE_CRYPTO_V2_HASH_DUPLICATE                        HashDuplicate;
  ONE_CRYPTO_V2_HASH_UPDATE                           HashUpdate;
  ONE_CRYPTO_V2_HASH_FINAL                            HashFinal;
  ONE_CRYPTO_V2_HASH_FREE                             HashFree;
  ONE_CRYPTO_V2_HASH_ALL                              HashAll;
  ONE_CRYPTO_V2_HMAC_NEW                              HmacNew;
  ONE_CRYPTO_V2_HMAC_DUPLICATE                        HmacDuplicate;
  ONE_CRYPTO_V2_HMAC_UPDATE                           HmacUpdate;
  ONE_CRYPTO_V2_HMAC_FINAL                            HmacFinal;
  ONE_CRYPTO_V2_HMAC_FREE                             HmacFree;
  ONE_CRYPTO_V2_HKDF                                  Hkdf;
  ONE_CRYPTO_V2_PBKDF2                                Pbkdf2;
  ONE_CRYPTO_V2_GET_RANDOM_BYTES                      GetRandomBytes;
  ONE_CRYPTO_V2_AEAD_ENCRYPT                          AeadEncrypt;
  ONE_CRYPTO_V2_AEAD_DECRYPT                          AeadDecrypt;
  ONE_CRYPTO_V2_CMS_VERIFY                            CmsVerify;
  ONE_CRYPTO_V2_CMS_GET_CERTIFICATE_BY_TBS_DIGEST     CmsGetCertificateByTbsDigest;
  ONE_CRYPTO_V2_FREE_CERTIFICATE_CACHE                FreeCertificateCache;
  ONE_CRYPTO_V2_CMS_ENCRYPT                           CmsEncrypt;
  ONE_CRYPTO_V2_CMS_DECRYPT                           CmsDecrypt;
  ONE_CRYPTO_V2_AUTHENTICODE_GET_HASH_ALGORITHM       AuthenticodeGetHashAlgorithm;
  ONE_CRYPTO_V2_AUTHENTICODE_VERIFY                   AuthenticodeVerify;
  ONE_CRYPTO_V2_AUTHENTICODE_VERIFY_TIMESTAMP         AuthenticodeVerifyTimestamp;
  ONE_CRYPTO_V2_X509_GET_TBS_DIGEST                   X509GetTbsDigest;
  ONE_CRYPTO_V2_X509_GET_COMMON_NAME                  X509GetCommonName;
  ONE_CRYPTO_V2_X509_CHECK_PUBLIC_KEY                 X509CheckPublicKey;
  ONE_CRYPTO_V2_FREE                                  Free;
  ONE_CRYPTO_V2_FREE_CERTIFICATE_CHAIN                FreeCertificateChain;
} ONE_CRYPTO_V2_PROTOCOL;

// Minimum size of v2.0, independent of future appended slots.
#define ONE_CRYPTO_V2_MIN_SIZE  (OFFSET_OF (ONE_CRYPTO_V2_PROTOCOL, FreeCertificateChain) + sizeof (ONE_CRYPTO_V2_FREE_CERTIFICATE_CHAIN))

STATIC inline
BOOLEAN
OneCryptoV2IsCompatible (
  IN CONST ONE_CRYPTO_V2_PROTOCOL  *Provider
  )
{
  return (Provider != NULL) && ((Provider->Revision >> 16) == 2) &&
         (Provider->Size >= ONE_CRYPTO_V2_MIN_SIZE) &&
          (Provider->GetProviderVersionString != NULL) &&
          (Provider->GetOperations != NULL) &&
          (Provider->GetOperationCapabilities != NULL) &&
          (Provider->GetHashAlgorithms != NULL) &&
          (Provider->HashGetDigestSize != NULL) &&
          (Provider->HashNew != NULL) &&
          (Provider->HashDuplicate != NULL) &&
          (Provider->HashUpdate != NULL) &&
          (Provider->HashFinal != NULL) &&
          (Provider->HashFree != NULL) &&
          (Provider->HashAll != NULL) &&
          (Provider->HmacNew != NULL) &&
          (Provider->HmacDuplicate != NULL) &&
          (Provider->HmacUpdate != NULL) &&
          (Provider->HmacFinal != NULL) &&
          (Provider->HmacFree != NULL) &&
          (Provider->Hkdf != NULL) &&
          (Provider->Pbkdf2 != NULL) &&
          (Provider->GetRandomBytes != NULL) &&
          (Provider->AeadEncrypt != NULL) &&
          (Provider->AeadDecrypt != NULL) &&
          (Provider->CmsVerify != NULL) &&
          (Provider->CmsGetCertificateByTbsDigest != NULL) &&
          (Provider->FreeCertificateCache != NULL) &&
          (Provider->CmsEncrypt != NULL) &&
          (Provider->CmsDecrypt != NULL) &&
          (Provider->AuthenticodeGetHashAlgorithm != NULL) &&
          (Provider->AuthenticodeVerify != NULL) &&
          (Provider->AuthenticodeVerifyTimestamp != NULL) &&
          (Provider->X509GetTbsDigest != NULL) &&
          (Provider->X509GetCommonName != NULL) &&
          (Provider->X509CheckPublicKey != NULL) &&
          (Provider->Free != NULL) &&
          (Provider->FreeCertificateChain != NULL);
}

#endif

