BINARY = bcc98e17-0190-4dbf-9204-d301e7015eee
CFG_TA_VERSION = 2
include ../ta_common.mk

# The same TA signed with a lower version for the downgrade test. Not
# named *.ta so that neither tee-supplicant nor --install-ta picks it up.
# Never encrypted: the secure storage TA management PTA only installs
# plain signed TAs.
all: $(out-dir)/$(BINARY).ta.v1
cleanfiles += $(out-dir)/$(BINARY).ta.v1
$(out-dir)/$(BINARY).ta.v1: $(out-dir)/$(BINARY).stripped.elf $(TA_SIGN_KEY) \
			     $(TA_SUBKEY_DEPS) $(lastword $(SIGN_ENC))
	@$(cmd-echo-silent) '  SIGN    $@'
	$(q)$(SIGN_ENC) --key $(TA_SIGN_KEY) $(TA_SUBKEY_ARGS) \
		--uuid $(BINARY) --ta-version 1 --in $< --out $@
