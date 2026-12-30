## @file
# A direct hash-only consumer needs the OpenSSL CRT, not BaseCryptLib.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

!if $(AGILE_DXE_USE_ONECRYPTO) == TRUE
  AgileCryptLib|CryptoPkg/Library/AgileCryptLibOnOneCrypto/AgileCryptLibOnOneCrypto.inf
!else
  AgileCryptLib|OpensslPkg/Library/AgileCryptLib/AgileCryptLib.inf
  OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
  NULL|OpensslPkg/Library/BaseCryptLib/OpensslDxeCrt.inf
!endif
