# XMSS Bench: times the device's part of a leanXMSS signature (the one-time key opened at the codeword the
# host found), with a TEST key loaded over USB. A measuring tool for a test device, never for real funds.
ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif
include $(BOLOS_SDK)/Makefile.defines
APPNAME      = "XMSS Bench"
APPVERSION_M = 0
APPVERSION_N = 0
APPVERSION_P = 5
APPVERSION   = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"
VARIANT_PARAM = COIN
VARIANT_VALUES = xmss_bench
APP_LOAD_PARAMS += --path "44'/1'" --curve secp256k1
ICONNAME = icons/app.gif
ENABLE_BLUETOOTH = 0
DEBUG ?= 0
APP_SOURCE_PATH += src
include $(BOLOS_SDK)/Makefile.standard_app
