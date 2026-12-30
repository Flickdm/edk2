## @file
# Component-scoped bindings for boot-services DXE consumers.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

!if $(AGILE_DXE_USE_ONECRYPTO) == TRUE
  AgileCryptLib|CryptoPkg/Library/AgileCryptLibOnOneCrypto/AgileCryptLibOnOneCrypto.inf
!else
  AgileCryptLib|OpensslPkg/Library/AgileCryptLib/AgileCryptLib.inf
  OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
!if $(CRYPTO_PROTOCOL_SUPPORT) != TRUE
  BaseCryptLib|OpensslPkg/Library/BaseCryptLib/BaseCryptLib.inf
!else
  NULL|OpensslPkg/Library/BaseCryptLib/OpensslDxeCrt.inf
!endif
!endif
