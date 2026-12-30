/** @file
  Check revocation decisions through both public verifier entry points.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Pkcs7Verify.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include "../../../CryptoPkg/Test/UnitTest/Library/AgileCryptLib/AgileSignatureFixtures.h"
#include "../../../CryptoPkg/Test/UnitTest/Library/BaseCryptLib/Pkcs7EncryptTestCert.h"

extern EFI_PKCS7_VERIFY_PROTOCOL  mPkcs7Verify;

#ifdef TEST_PKCS7_ONECRYPTO
EFI_STATUS EFIAPI OneCryptoBinEntry (EFI_HANDLE Handle, EFI_SYSTEM_TABLE *Table);
EFI_STATUS EFIAPI OneCryptoLoaderEntry (EFI_HANDLE Handle, EFI_SYSTEM_TABLE *Table);
STATIC EFI_GUID  *mProtocols[2];
STATIC VOID      *mInterfaces[2];

STATIC EFI_STATUS EFIAPI
Install (EFI_HANDLE *Handle, EFI_GUID *Guid, EFI_INTERFACE_TYPE Type, VOID *Interface)
{
  UINTN  Index;

  Index = (mProtocols[0] == NULL) ? 0 : 1;
  mProtocols[Index]  = Guid;
  mInterfaces[Index] = Interface;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Locate (EFI_GUID *Guid, VOID *Registration, VOID **Interface)
{
  UINTN  Index;

  for (Index = 0; Index < ARRAY_SIZE (mProtocols); Index++) {
    if ((mProtocols[Index] != NULL) && CompareGuid (Guid, mProtocols[Index])) {
      *Interface = mInterfaces[Index];
      return EFI_SUCCESS;
    }
  }

  return EFI_NOT_FOUND;
}
#endif

STATIC VOID
InitList (EFI_SIGNATURE_LIST *List, EFI_GUID *Type, CONST VOID *Data, UINTN Size)
{
  EFI_SIGNATURE_DATA  *Entry;

  CopyGuid (&List->SignatureType, Type);
  List->SignatureHeaderSize = 0;
  List->SignatureSize       = (UINT32)(sizeof (EFI_GUID) + Size);
  List->SignatureListSize   = sizeof (*List) + List->SignatureSize;
  Entry = (EFI_SIGNATURE_DATA *)(List + 1);
  CopyMem (Entry->SignatureData, Data, Size);
}

STATIC void
TestDecisions (void **State)
{
  UINT8               Trust[sizeof (EFI_SIGNATURE_LIST) + sizeof (EFI_GUID) + MAX (sizeof (mFixtureRoot), sizeof (mPkcs7TestRecipient1Cert))];
  UINT8               Deny[sizeof (EFI_SIGNATURE_LIST) + sizeof (EFI_GUID) + SHA512_DIGEST_SIZE + sizeof (EFI_TIME)];
  EFI_SIGNATURE_LIST  *Allowed[] = { (EFI_SIGNATURE_LIST *)Trust, NULL };
  EFI_SIGNATURE_LIST  *Revoked[] = { (EFI_SIGNATURE_LIST *)Deny, NULL };
  UINT8               Digest[SHA512_DIGEST_SIZE + sizeof (EFI_TIME)] = { 0 };
  UINT8               *Tbs;
  UINTN               TbsSize;
  STATIC CONST CHAR8  Payload[] = "Attached RSA CMS";

  InitList (Allowed[0], &gEfiCertX509Guid, mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert));
  assert_true (Sha256HashAll (Payload, sizeof (Payload), Digest));
  InitList (Revoked[0], &gEfiCertSha256Guid, Digest, SHA256_DIGEST_SIZE);
#define CHECK_BUFFER()  mPkcs7Verify.VerifyBuffer (&mPkcs7Verify, (VOID *)mAttachedRsaCms, sizeof (mAttachedRsaCms), NULL, 0, Allowed, Revoked, Allowed, NULL, NULL)
#define CHECK_SIGNATURE()  mPkcs7Verify.VerifySignature (&mPkcs7Verify, (VOID *)mAuth384, sizeof (mAuth384), (VOID *)mPeHash384, sizeof (mPeHash384), Allowed, Revoked, Allowed)
#ifdef TEST_PKCS7_ONECRYPTO
  gBS->LocateProtocol           = Locate;
  gBS->InstallProtocolInterface = Install;
  assert_int_equal (CHECK_BUFFER (), EFI_NOT_FOUND);
  InitList (Allowed[0], &gEfiCertX509Guid, mFixtureRoot, sizeof (mFixtureRoot));
  InitList (Revoked[0], &gEfiCertX509Sha512Guid, Digest, sizeof (Digest));
  assert_int_equal (CHECK_SIGNATURE (), EFI_NOT_FOUND);
  assert_int_equal (OneCryptoBinEntry (NULL, NULL), EFI_SUCCESS);
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_SUCCESS);
  InitList (Allowed[0], &gEfiCertX509Guid, mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert));
  InitList (Revoked[0], &gEfiCertSha256Guid, Digest, SHA256_DIGEST_SIZE);
#endif
  assert_int_equal (CHECK_BUFFER (), EFI_SECURITY_VIOLATION);
  Deny[Revoked[0]->SignatureListSize - 1] ^= 1;
  assert_int_equal (CHECK_BUFFER (), EFI_SUCCESS);
  CopyGuid (&Revoked[0]->SignatureType, &gEfiPkcs7VerifyProtocolGuid);
  assert_int_equal (CHECK_BUFFER (), EFI_SUCCESS);

  assert_true (Sha384HashAll (Payload, sizeof (Payload), Digest));
  InitList (Revoked[0], &gEfiCertSha384Guid, Digest, SHA384_DIGEST_SIZE);
  assert_int_equal (CHECK_BUFFER (), EFI_SECURITY_VIOLATION);
  assert_true (Sha512HashAll (Payload, sizeof (Payload), Digest));
  InitList (Revoked[0], &gEfiCertSha512Guid, Digest, SHA512_DIGEST_SIZE);
  assert_int_equal (CHECK_BUFFER (), EFI_SECURITY_VIOLATION);
#ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
  assert_true (Sha1HashAll (Payload, sizeof (Payload), Digest));
  InitList (Revoked[0], &gEfiCertSha1Guid, Digest, SHA1_DIGEST_SIZE);
  assert_int_equal (CHECK_BUFFER (), EFI_SECURITY_VIOLATION);
#endif

  assert_true (X509GetTBSCert (mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert), &Tbs, &TbsSize));
  assert_true (Sha512HashAll (Tbs, TbsSize, Digest));
  InitList (Revoked[0], &gEfiCertX509Sha512Guid, Digest, sizeof (Digest));
  assert_int_equal (CHECK_BUFFER (), EFI_SECURITY_VIOLATION);
  Deny[sizeof (EFI_SIGNATURE_LIST) + sizeof (EFI_GUID)] ^= 1;
  assert_int_equal (CHECK_BUFFER (), EFI_SUCCESS);
  Revoked[0]->SignatureSize--;
  assert_int_equal (CHECK_BUFFER (), EFI_COMPROMISED_DATA);

  InitList (Allowed[0], &gEfiCertX509Guid, mFixtureRoot, sizeof (mFixtureRoot));
  InitList (Revoked[0], &gEfiCertSha384Guid, mPeHash384, sizeof (mPeHash384));
  assert_int_equal (CHECK_SIGNATURE (), EFI_SECURITY_VIOLATION);
  Deny[Revoked[0]->SignatureListSize - 1] ^= 1;
  assert_int_equal (CHECK_SIGNATURE (), EFI_SUCCESS);
}

int
main (void)
{
  const struct CMUnitTest  Tests[] = { cmocka_unit_test (TestDecisions) };

  return cmocka_run_group_tests (Tests, NULL, NULL);
}
