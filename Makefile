.PHONY: help build up wait enumerate request crack all runlog logs capture down clean

help:
	@echo "Targets:"
	@echo "  build      build both images"
	@echo "  up         start the DC"
	@echo "  enumerate  LDAP: list SPN accounts (no tickets requested)"
	@echo "  request    request TGS tickets -> out/kerberoast.txt"
	@echo "  crack      hashcat against wordlist.txt"
	@echo "  all        up + full chain (enumerate, request, crack)"
	@echo "  runlog     full build+run with a timestamped transcript and failure dump"
	@echo "  logs       tail the DC logs (Kerberos / LDAP activity)"
	@echo "  capture    inspect the DC packet capture with tcpdump"
	@echo "  down       stop containers, keep volumes"
	@echo "  clean      stop containers AND delete volumes + out/"

build:
	docker compose build

up:
	docker compose up -d dc

wait:
	docker compose run --rm attacker wait

enumerate:
	docker compose run --rm attacker enumerate

request:
	docker compose run --rm attacker request

crack:
	docker compose run --rm attacker crack

all:
	docker compose run --rm attacker all

runlog:
	bash ./runlog.sh

logs:
	docker compose logs --tail=300 dc

capture:
	docker compose run --rm --no-deps attacker tcpdump -nn -r /capture/dc.pcap 'port 88 or port 389'

down:
	docker compose down

clean:
	docker compose down -v
	rm -rf out
