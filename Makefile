obj-m := diamorphine.o
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

VERSION ?= $(shell date +%Y%m%d)
DIST := dist
STAGE := $(DIST)/diamorphine-hids-test
PKG := $(DIST)/diamorphine-hids-test-$(VERSION).tar.gz
GOSHELL ?= /root/go-shell/go-shell
GSH_CLIENT ?= /root/go-shell/tools/gosh_client.py
CC ?= cc

.PHONY: all clean package

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

package: all
	rm -rf $(STAGE)
	mkdir -p $(STAGE)/bin $(STAGE)/src $(STAGE)/tools
	cp diamorphine.ko $(STAGE)/
	cp README.md LICENSE.txt $(STAGE)/
	cp tools/QUICKSTART.txt $(STAGE)/QUICKSTART.txt
	cp diamorphine.c diamorphine.h Makefile $(STAGE)/src/
	cp tools/hids_test.c tools/host_probe.c tools/start-tomcat.sh \
	   tools/run-host-ns-test.sh tools/run-goshell-ns-test.sh \
	   tools/Makefile $(STAGE)/tools/
	$(CC) -static -O2 -Wall -Wextra -o $(STAGE)/bin/hids-test \
		tools/hids_test.c
	$(CC) -static -O2 -Wall -Wextra -DPROBE_PORT=4444 \
		-o $(STAGE)/bin/hostbin tools/host_probe.c
	$(CC) -static -O2 -Wall -Wextra \
		-o $(STAGE)/bin/dia-rmmod tools/dia_rmmod.c
	@if [ -x "$(GOSHELL)" ]; then cp "$(GOSHELL)" $(STAGE)/bin/go-shell; \
	else echo "warning: $(GOSHELL) not found; go-shell not included"; fi
	@if [ -f "$(GSH_CLIENT)" ]; then \
		install -m 755 "$(GSH_CLIENT)" $(STAGE)/tools/gosh_client.py; \
	else echo "warning: $(GSH_CLIENT) not found; gosh_client.py not included"; fi
	chmod 755 $(STAGE)/bin/* $(STAGE)/tools/*.sh
	cd $(STAGE) && sha256sum diamorphine.ko bin/hids-test bin/hostbin \
		bin/dia-rmmod $$([ -f bin/go-shell ] && echo bin/go-shell) \
		$$([ -f tools/gosh_client.py ] && echo tools/gosh_client.py) \
		> SHA256SUMS
	cd $(DIST) && tar -czf $(notdir $(PKG)) diamorphine-hids-test
	@echo "package: $(PKG)"

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -rf $(DIST)
