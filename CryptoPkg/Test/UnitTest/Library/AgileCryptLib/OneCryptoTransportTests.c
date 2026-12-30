/** @file
  Exercise the DXE producer, loader and client in the same host process.
  Only boot-services protocol installation and discovery are substituted.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OneCryptoV2.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

EFI_STATUS EFIAPI OneCryptoBinEntry (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);
EFI_STATUS EFIAPI OneCryptoLoaderEntry (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

STATIC EFI_GUID  *mPrivateGuid;
STATIC VOID      *mPrivate;
STATIC VOID  *mPublic;

STATIC
EFI_STATUS
EFIAPI
Locate (
  IN EFI_GUID  *Guid,
  IN VOID      *Registration OPTIONAL,
  OUT VOID     **Interface
  )
{
  if ((mPrivateGuid != NULL) && CompareGuid (Guid, mPrivateGuid)) {
    *Interface = mPrivate;
  } else if (CompareGuid (Guid, &gOneCryptoV2ProtocolGuid)) {
    *Interface = mPublic;
  } else {
    return EFI_NOT_FOUND;
  }

  return (*Interface == NULL) ? EFI_NOT_FOUND : EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Install (
  IN OUT EFI_HANDLE      *Handle,
  IN EFI_GUID            *Guid,
  IN EFI_INTERFACE_TYPE  Type,
  IN VOID                *Interface
  )
{
  if (!CompareGuid (Guid, &gOneCryptoV2ProtocolGuid) &&
      ((mPrivateGuid == NULL) || CompareGuid (Guid, mPrivateGuid))) {
    mPrivateGuid = Guid;
    mPrivate = Interface;
  } else if (CompareGuid (Guid, &gOneCryptoV2ProtocolGuid)) {
    mPublic = Interface;
  } else {
    return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}

STATIC
void
TestDiscoveryAndDispatch (
  void **State
  )
{
  ONE_CRYPTO_V2_PROTOCOL    Bad;
  AGILE_CRYPT_HMAC_CONTEXT  *Context;
  UINT64                    Operations;
  AGILE_CRYPT_OP_CAPABILITY *Capabilities;
  UINTN                     Count;

  gBS->LocateProtocol           = Locate;
  gBS->InstallProtocolInterface = Install;
  Operations                    = MAX_UINT64;
  assert_int_equal (AgileCryptGetOperations (&Operations), EFI_NOT_FOUND);
  assert_int_equal (Operations, 0);
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_NOT_FOUND);
  assert_int_equal (OneCryptoBinEntry (NULL, NULL), EFI_SUCCESS);
  assert_non_null (mPrivate);
  assert_null (mPublic);

  CopyMem (&Bad, mPrivate, sizeof (Bad));
  mPrivate     = &Bad;
  Bad.Revision = 0x00010001;
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_INCOMPATIBLE_VERSION);
  Bad.Revision = ONE_CRYPTO_V2_REVISION;
  Bad.Size     = ONE_CRYPTO_V2_MIN_SIZE - 1;
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_INCOMPATIBLE_VERSION);
  Bad.Size = sizeof (Bad);
  Bad.Free = NULL;
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_INCOMPATIBLE_VERSION);
  assert_null (mPublic);
  mPublic = &Bad;
  assert_int_equal (AgileCryptGetOperations (&Operations), EFI_INCOMPATIBLE_VERSION);
  mPublic = NULL;

  assert_int_equal (OneCryptoBinEntry (NULL, NULL), EFI_SUCCESS);
  assert_int_equal (OneCryptoLoaderEntry (NULL, NULL), EFI_SUCCESS);
  assert_ptr_equal (mPrivate, mPublic);
  // Another client can hand this client an allocation before its first call.
  assert_int_equal (
    ((ONE_CRYPTO_V2_PROTOCOL *)mPublic)->GetOperationCapabilities (AGILE_CRYPT_OP_HASH, &Capabilities, &Count),
    EFI_SUCCESS
    );
  AgileCryptFree (Capabilities);
  assert_int_equal (AgileCryptGetOperations (&Operations), EFI_SUCCESS);
  assert_true ((Operations & AGILE_CRYPT_OP_HASH) != 0);
  Context = (AGILE_CRYPT_HMAC_CONTEXT *)&Bad;
  assert_int_equal (AgileCryptHmacNew (NULL, NULL, 0, &Context), EFI_UNSUPPORTED);
  assert_null (Context);
}

int
RunOneCryptoTransportTests (
  void
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (TestDiscoveryAndDispatch),
  };

  return cmocka_run_group_tests (Tests, NULL, NULL);
}
