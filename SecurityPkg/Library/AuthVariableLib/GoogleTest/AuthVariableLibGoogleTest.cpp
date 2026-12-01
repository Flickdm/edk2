/** @file
  Regression tests for unsigned PK enrollment in standard Secure Boot mode.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/GoogleTestLib.h>

extern "C" {
  #include "../AuthServiceInternal.h"
  #include <Library/VariablePolicyLib.h>

  BOOLEAN
  EFIAPI
  UserPhysicalPresent (
    VOID
    )
  {
    return FALSE;
  }

  BOOLEAN
  EFIAPI
  IsVariablePolicyEnabled (
    VOID
    )
  {
    return TRUE;
  }
}

class PkEnrollmentTest : public testing::Test {
protected:
  static UINT8 SetupMode;
  static AUTH_VARIABLE_INFO WrittenVariable;
  static EFI_STATUS UpdateStatus;
  static UINTN UpdateCount;
  AUTH_VAR_LIB_CONTEXT_IN Context;
  UINT8 Data[OFFSET_OF_AUTHINFO2_CERT_DATA + sizeof (EFI_SIGNATURE_LIST) + sizeof (EFI_GUID) + 256];
  EFI_VARIABLE_AUTHENTICATION_2 *Auth;
  EFI_SIGNATURE_LIST *SignatureList;
  static constexpr UINT32 Attributes = EFI_VARIABLE_NON_VOLATILE |
                                       EFI_VARIABLE_BOOTSERVICE_ACCESS |
                                       EFI_VARIABLE_RUNTIME_ACCESS |
                                       EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;

  static EFI_STATUS EFIAPI
  FindVariable (
    CHAR16              *VariableName,
    EFI_GUID            *VendorGuid,
    AUTH_VARIABLE_INFO  *VariableInfo
    )
  {
    if (CompareGuid (VendorGuid, &gEfiGlobalVariableGuid) &&
        (StrCmp (VariableName, (CONST CHAR16 *)EFI_SETUP_MODE_NAME) == 0))
    {
      VariableInfo->Data     = &SetupMode;
      VariableInfo->DataSize = sizeof (SetupMode);
      return EFI_SUCCESS;
    }

    return EFI_NOT_FOUND;
  }

  static EFI_STATUS EFIAPI
  UpdateVariable (
    AUTH_VARIABLE_INFO  *VariableInfo
    )
  {
    WrittenVariable = *VariableInfo;
    UpdateCount++;
    return UpdateStatus;
  }

  static BOOLEAN EFIAPI
  AtRuntime (
    VOID
    )
  {
    return TRUE;
  }

  void
  SetUp (
    ) override
  {
    ZeroMem (&Context, sizeof (Context));
    Context.FindVariable   = FindVariable;
    Context.UpdateVariable = UpdateVariable;
    Context.AtRuntime      = AtRuntime;
    mAuthVarLibContextIn   = &Context;
    mPlatformMode          = SETUP_MODE;
    SetupMode              = SETUP_MODE;
    UpdateCount            = 0;
    UpdateStatus           = EFI_SUCCESS;
    ZeroMem (&WrittenVariable, sizeof (WrittenVariable));
    ZeroMem (Data, sizeof (Data));

    Auth                                = (EFI_VARIABLE_AUTHENTICATION_2 *)Data;
    Auth->TimeStamp.Year                = 2026;
    Auth->TimeStamp.Month               = 1;
    Auth->TimeStamp.Day                 = 1;
    Auth->AuthInfo.Hdr.dwLength         = OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData);
    Auth->AuthInfo.Hdr.wRevision        = 0x0200;
    Auth->AuthInfo.Hdr.wCertificateType = WIN_CERT_TYPE_EFI_GUID;
    Auth->AuthInfo.CertType             = gEfiCertPkcs7Guid;
    SignatureList                       = (EFI_SIGNATURE_LIST *)(Data + OFFSET_OF_AUTHINFO2_CERT_DATA);
    SignatureList->SignatureType        = EFI_CERT_RSA2048_GUID;
    SignatureList->SignatureListSize    = sizeof (Data) - OFFSET_OF_AUTHINFO2_CERT_DATA;
    SignatureList->SignatureSize        = sizeof (EFI_GUID) + 256;
    SetMem (Data + OFFSET_OF_AUTHINFO2_CERT_DATA + sizeof (EFI_SIGNATURE_LIST) + sizeof (EFI_GUID), 256, 0xA5);
  }

  void
  TearDown (
    ) override
  {
    mAuthVarLibContextIn = NULL;
  }

  EFI_STATUS
  Enroll (
    UINTN  DataSize = sizeof (Data)
    )
  {
    return AuthVariableLibProcessVariable (
             (CHAR16 *)EFI_PLATFORM_KEY_NAME,
             &gEfiGlobalVariableGuid,
             Data,
             DataSize,
             Attributes
             );
  }
};

UINT8               PkEnrollmentTest::SetupMode;
AUTH_VARIABLE_INFO  PkEnrollmentTest::WrittenVariable;
EFI_STATUS          PkEnrollmentTest::UpdateStatus;
UINTN               PkEnrollmentTest::UpdateCount;

TEST_F (PkEnrollmentTest, UnsignedEnrollmentFollowsPolicy) {
  EFI_STATUS  Status = Enroll ();

  if (FeaturePcdGet (PcdRequireSelfSignedPk)) {
    EXPECT_EQ (Status, EFI_SECURITY_VIOLATION);
    EXPECT_EQ (UpdateCount, 0u);
    EXPECT_EQ (mPlatformMode, (UINT32)SETUP_MODE);
    EXPECT_EQ (SetupMode, SETUP_MODE);
  } else {
    ASSERT_EQ (Status, EFI_SUCCESS);
    ASSERT_EQ (UpdateCount, 1u);
    EXPECT_EQ (WrittenVariable.Data, SignatureList);
    EXPECT_EQ (WrittenVariable.DataSize, sizeof (Data) - OFFSET_OF_AUTHINFO2_CERT_DATA);
    EXPECT_EQ (WrittenVariable.Attributes, Attributes);
    ASSERT_NE (WrittenVariable.TimeStamp, nullptr);
    EXPECT_EQ (CompareMem (WrittenVariable.TimeStamp, &Auth->TimeStamp, sizeof (EFI_TIME)), 0);
    EXPECT_EQ (mPlatformMode, (UINT32)USER_MODE);
    EXPECT_EQ (SetupMode, USER_MODE);
  }
}

TEST_F (PkEnrollmentTest, UnsignedReplacementIsRejectedInUserMode) {
  mPlatformMode = USER_MODE;
  SetupMode     = USER_MODE;

  EXPECT_EQ (Enroll (), EFI_SECURITY_VIOLATION);
  EXPECT_EQ (UpdateCount, 0u);
  EXPECT_EQ (mPlatformMode, (UINT32)USER_MODE);
  EXPECT_EQ (SetupMode, USER_MODE);
}

TEST_F (PkEnrollmentTest, InvalidSignatureListIsNotStored) {
  SignatureList->SignatureSize--;

  EXPECT_EQ (Enroll (), FeaturePcdGet (PcdRequireSelfSignedPk) ? EFI_SECURITY_VIOLATION : EFI_INVALID_PARAMETER);
  EXPECT_EQ (UpdateCount, 0u);
  EXPECT_EQ (mPlatformMode, (UINT32)SETUP_MODE);
}

TEST_F (PkEnrollmentTest, EmptyPayloadDoesNotEnterUserMode) {
  EFI_STATUS  Status = Enroll (OFFSET_OF_AUTHINFO2_CERT_DATA);

  EXPECT_EQ (Status, FeaturePcdGet (PcdRequireSelfSignedPk) ? EFI_SECURITY_VIOLATION : EFI_SUCCESS);
  EXPECT_EQ (UpdateCount, FeaturePcdGet (PcdRequireSelfSignedPk) ? 0u : 1u);
  EXPECT_EQ (mPlatformMode, (UINT32)SETUP_MODE);
  EXPECT_EQ (SetupMode, SETUP_MODE);
}

TEST_F (PkEnrollmentTest, FailedWriteDoesNotEnterUserMode) {
  UpdateStatus = EFI_OUT_OF_RESOURCES;

  EXPECT_EQ (Enroll (), FeaturePcdGet (PcdRequireSelfSignedPk) ? EFI_SECURITY_VIOLATION : EFI_OUT_OF_RESOURCES);
  EXPECT_EQ (UpdateCount, FeaturePcdGet (PcdRequireSelfSignedPk) ? 0u : 1u);
  EXPECT_EQ (mPlatformMode, (UINT32)SETUP_MODE);
  EXPECT_EQ (SetupMode, SETUP_MODE);
}

int
main (
  int   Argc,
  char  *Argv[]
  )
{
  testing::InitGoogleTest (&Argc, Argv);
  return RUN_ALL_TESTS ();
}
