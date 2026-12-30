/** @file
  Forward the AgileCryptLib contract to one resident DXE provider.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OneCryptoV2.h>

STATIC ONE_CRYPTO_V2_PROTOCOL  *mProvider;

STATIC
EFI_STATUS
BindProvider (
  VOID
  )
{
  ONE_CRYPTO_V2_PROTOCOL  *Provider;
  EFI_STATUS              Status;

  if (mProvider != NULL) {
    return EFI_SUCCESS;
  }

  Status = gBS->LocateProtocol (&gOneCryptoV2ProtocolGuid, NULL, (VOID **)&Provider);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (!OneCryptoV2IsCompatible (Provider)) {
    return EFI_INCOMPATIBLE_VERSION;
  }

  mProvider = Provider;
  return EFI_SUCCESS;
}

STATIC
BOOLEAN
CanRelease (
  VOID
  )
{
  EFI_STATUS  Status;

  // The allocation may have originated in another DXE client of this provider.
  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "OneCrypto v2: cannot release provider allocation: %r\n", Status));
    ASSERT_EFI_ERROR (Status);
    return FALSE;
  }

  return TRUE;
}

EFI_STATUS
EFIAPI
AgileCryptGetProviderVersionString (
  OUT    CHAR8  *Buffer OPTIONAL,
  IN OUT UINTN  *BufferSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->GetProviderVersionString (Buffer, BufferSize);
}

EFI_STATUS
EFIAPI
AgileCryptGetOperations (
  OUT UINT64  *Operations
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Operations != NULL) {
      *Operations = 0;
    }

    return Status;
  }

  return mProvider->GetOperations (Operations);
}

EFI_STATUS
EFIAPI
AgileCryptGetOperationCapabilities (
  IN  UINT64                     Operation,
  OUT AGILE_CRYPT_OP_CAPABILITY  **Capabilities,
  OUT UINTN                      *CapabilityCount
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Capabilities != NULL) {
      *Capabilities = NULL;
    }

    if (CapabilityCount != NULL) {
      *CapabilityCount = 0;
    }

    return Status;
  }

  return mProvider->GetOperationCapabilities (Operation, Capabilities, CapabilityCount);
}

EFI_STATUS
EFIAPI
AgileCryptGetHashAlgorithms (
  OUT    EFI_GUID  *Algorithms OPTIONAL,
  IN OUT UINTN     *AlgorithmCount
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->GetHashAlgorithms (Algorithms, AlgorithmCount);
}

EFI_STATUS
EFIAPI
AgileCryptHashGetDigestSize (
  IN  CONST EFI_GUID  *HashAlgorithm,
  OUT UINTN           *DigestSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (DigestSize != NULL) {
      *DigestSize = 0;
    }

    return Status;
  }

  return mProvider->HashGetDigestSize (HashAlgorithm, DigestSize);
}

EFI_STATUS
EFIAPI
AgileCryptHashNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  OUT AGILE_CRYPT_HASH_CONTEXT  **Context
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Context != NULL) {
      *Context = NULL;
    }

    return Status;
  }

  return mProvider->HashNew (HashAlgorithm, Context);
}

EFI_STATUS
EFIAPI
AgileCryptHashDuplicate (
  IN  CONST AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT AGILE_CRYPT_HASH_CONTEXT        **NewContext
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (NewContext != NULL) {
      *NewContext = NULL;
    }

    return Status;
  }

  return mProvider->HashDuplicate (Context, NewContext);
}

EFI_STATUS
EFIAPI
AgileCryptHashUpdate (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->HashUpdate (Context, Data, DataSize);
}

EFI_STATUS
EFIAPI
AgileCryptHashFinal (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT    VOID                      *Digest      OPTIONAL,
  IN OUT UINTN                     *DigestSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->HashFinal (Context, Digest, DigestSize);
}

VOID
EFIAPI
AgileCryptHashFree (
  IN AGILE_CRYPT_HASH_CONTEXT  *Context  OPTIONAL
  )
{
  if (Context == NULL) {
    return;
  }

  if (CanRelease ()) {
    mProvider->HashFree (Context);
  }
}

EFI_STATUS
EFIAPI
AgileCryptHashAll (
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Data        OPTIONAL,
  IN     UINTN           DataSize,
  OUT    VOID            *Digest      OPTIONAL,
  IN OUT UINTN           *DigestSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->HashAll (HashAlgorithm, Data, DataSize, Digest, DigestSize);
}

EFI_STATUS
EFIAPI
AgileCryptHmacNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  IN  CONST VOID                *Key,
  IN  UINTN                     KeySize,
  OUT AGILE_CRYPT_HMAC_CONTEXT  **Context
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Context != NULL) {
      *Context = NULL;
    }

    return Status;
  }

  return mProvider->HmacNew (HashAlgorithm, Key, KeySize, Context);
}

EFI_STATUS
EFIAPI
AgileCryptHmacDuplicate (
  IN  CONST AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT AGILE_CRYPT_HMAC_CONTEXT        **NewContext
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (NewContext != NULL) {
      *NewContext = NULL;
    }

    return Status;
  }

  return mProvider->HmacDuplicate (Context, NewContext);
}

EFI_STATUS
EFIAPI
AgileCryptHmacUpdate (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->HmacUpdate (Context, Data, DataSize);
}

EFI_STATUS
EFIAPI
AgileCryptHmacFinal (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT    VOID                      *Mac      OPTIONAL,
  IN OUT UINTN                     *MacSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->HmacFinal (Context, Mac, MacSize);
}

VOID
EFIAPI
AgileCryptHmacFree (
  IN AGILE_CRYPT_HMAC_CONTEXT  *Context  OPTIONAL
  )
{
  if (Context == NULL) {
    return;
  }

  if (CanRelease ()) {
    mProvider->HmacFree (Context);
  }
}

EFI_STATUS
EFIAPI
AgileCryptHkdf (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Ikm,
  IN  UINTN           IkmSize,
  IN  CONST VOID      *Salt      OPTIONAL,
  IN  UINTN           SaltSize,
  IN  CONST VOID      *Info      OPTIONAL,
  IN  UINTN           InfoSize,
  OUT VOID            *Okm,
  IN  UINTN           OkmSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->Hkdf (HashAlgorithm, Ikm, IkmSize, Salt, SaltSize, Info, InfoSize, Okm, OkmSize);
}

EFI_STATUS
EFIAPI
AgileCryptPbkdf2 (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Password,
  IN  UINTN           PasswordSize,
  IN  CONST VOID      *Salt,
  IN  UINTN           SaltSize,
  IN  UINTN           IterationCount,
  OUT VOID            *DerivedKey,
  IN  UINTN           DerivedKeySize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->Pbkdf2 (HashAlgorithm, Password, PasswordSize, Salt, SaltSize, IterationCount, DerivedKey, DerivedKeySize);
}

EFI_STATUS
EFIAPI
AgileCryptGetRandomBytes (
  OUT VOID   *Buffer,
  IN  UINTN  BufferSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->GetRandomBytes (Buffer, BufferSize);
}

EFI_STATUS
EFIAPI
AgileCryptAeadEncrypt (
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
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->AeadEncrypt (AeadAlgorithm, Key, KeySize, Nonce, NonceSize, Aad, AadSize, Plaintext, PlaintextSize, Ciphertext, Tag, TagSize);
}

EFI_STATUS
EFIAPI
AgileCryptAeadDecrypt (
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
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->AeadDecrypt (AeadAlgorithm, Key, KeySize, Nonce, NonceSize, Aad, AadSize, Ciphertext, CiphertextSize, Tag, TagSize, Plaintext);
}

EFI_STATUS
EFIAPI
AgileCryptCmsVerify (
  IN  CONST VOID                        *SignedData,
  IN  UINTN                             SignedDataSize,
  IN  CONST VOID                        *DetachedContent      OPTIONAL,
  IN  UINTN                             DetachedContentSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT VOID                              **AttachedContent     OPTIONAL,
  OUT UINTN                             *AttachedContentSize  OPTIONAL,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain         OPTIONAL
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (AttachedContent != NULL) {
      *AttachedContent = NULL;
    }

    if (AttachedContentSize != NULL) {
      *AttachedContentSize = 0;
    }

    if (SignerChain != NULL) {
      *SignerChain = NULL;
    }

    return Status;
  }

  return mProvider->CmsVerify (SignedData, SignedDataSize, DetachedContent, DetachedContentSize, Options, AttachedContent, AttachedContentSize, SignerChain);
}

EFI_STATUS
EFIAPI
AgileCryptCmsGetCertificateByTbsDigest (
  IN OUT AGILE_CRYPT_CERTIFICATE_CACHE  **Cache  OPTIONAL,
  IN  CONST VOID                   *SignedData,
  IN  UINTN                        SignedDataSize,
  IN  CONST EFI_GUID               *HashAlgorithm,
  IN  CONST VOID                   *TbsDigest,
  IN  UINTN                        TbsDigestSize,
  OUT AGILE_CRYPT_CERTIFICATE      *Certificate
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Certificate != NULL) {
      Certificate->Data = NULL;
      Certificate->Size = 0;
    }

    return Status;
  }

  return mProvider->CmsGetCertificateByTbsDigest (Cache, SignedData, SignedDataSize, HashAlgorithm, TbsDigest, TbsDigestSize, Certificate);
}

VOID
EFIAPI
AgileCryptFreeCertificateCache (
  IN AGILE_CRYPT_CERTIFICATE_CACHE  *Cache  OPTIONAL
  )
{
  if (Cache == NULL) {
    return;
  }

  if (CanRelease ()) {
    mProvider->FreeCertificateCache (Cache);
  }
}

EFI_STATUS
EFIAPI
AgileCryptCmsEncrypt (
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipients,
  IN  UINTN                          RecipientCount,
  IN  CONST EFI_GUID                 *ContentEncryption  OPTIONAL,
  IN  CONST VOID                     *Content,
  IN  UINTN                          ContentSize,
  OUT VOID                           **EnvelopedData,
  OUT UINTN                          *EnvelopedDataSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (EnvelopedData != NULL) {
      *EnvelopedData = NULL;
    }

    if (EnvelopedDataSize != NULL) {
      *EnvelopedDataSize = 0;
    }

    return Status;
  }

  return mProvider->CmsEncrypt (Recipients, RecipientCount, ContentEncryption, Content, ContentSize, EnvelopedData, EnvelopedDataSize);
}

EFI_STATUS
EFIAPI
AgileCryptCmsDecrypt (
  IN  CONST VOID                     *EnvelopedData,
  IN  UINTN                          EnvelopedDataSize,
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *PrivateKey,
  IN  UINTN                          PrivateKeySize,
  OUT VOID                           **Content,
  OUT UINTN                          *ContentSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (Content != NULL) {
      *Content = NULL;
    }

    if (ContentSize != NULL) {
      *ContentSize = 0;
    }

    return Status;
  }

  return mProvider->CmsDecrypt (EnvelopedData, EnvelopedDataSize, Recipient, PrivateKey, PrivateKeySize, Content, ContentSize);
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeGetHashAlgorithm (
  IN  CONST VOID  *AuthData,
  IN  UINTN       AuthDataSize,
  OUT EFI_GUID    *HashAlgorithm
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->AuthenticodeGetHashAlgorithm (AuthData, AuthDataSize, HashAlgorithm);
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerify (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST VOID                        *ImageHash,
  IN  UINTN                             ImageHashSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain  OPTIONAL
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    if (SignerChain != NULL) {
      *SignerChain = NULL;
    }

    return Status;
  }

  return mProvider->AuthenticodeVerify (AuthData, AuthDataSize, ImageHash, ImageHashSize, Options, SignerChain);
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerifyTimestamp (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT EFI_TIME                          *SigningTime
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->AuthenticodeVerifyTimestamp (AuthData, AuthDataSize, Options, SigningTime);
}

EFI_STATUS
EFIAPI
AgileCryptX509GetTbsDigest (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  IN     CONST EFI_GUID                 *HashAlgorithm,
  OUT    VOID                           *Digest,
  IN OUT UINTN                          *DigestSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->X509GetTbsDigest (Certificate, HashAlgorithm, Digest, DigestSize);
}

EFI_STATUS
EFIAPI
AgileCryptX509GetCommonName (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  OUT    CHAR8                          *CommonName      OPTIONAL,
  IN OUT UINTN                          *CommonNameSize
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->X509GetCommonName (Certificate, CommonName, CommonNameSize);
}

EFI_STATUS
EFIAPI
AgileCryptX509CheckPublicKey (
  IN CONST AGILE_CRYPT_CERTIFICATE  *Certificate
  )
{
  EFI_STATUS  Status;

  Status = BindProvider ();
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return mProvider->X509CheckPublicKey (Certificate);
}

VOID
EFIAPI
AgileCryptFree (
  IN VOID  *Buffer  OPTIONAL
  )
{
  if (Buffer == NULL) {
    return;
  }

  if (CanRelease ()) {
    mProvider->Free (Buffer);
  }
}

VOID
EFIAPI
AgileCryptFreeCertificateChain (
  IN AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain  OPTIONAL
  )
{
  if (Chain == NULL) {
    return;
  }

  if (CanRelease ()) {
    mProvider->FreeCertificateChain (Chain);
  }
}
