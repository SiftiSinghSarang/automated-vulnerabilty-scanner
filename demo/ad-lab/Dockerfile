FROM debian:bookworm-slim

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils && \
    rm -rf /var/lib/apt/lists/*

COPY demo/ad-lab/ad_schema.ldif /etc/ldap/schema/vulnscope-ad.ldif
COPY demo/ad-lab/seed.ldif /etc/ldap/seed.ldif
COPY demo/ad-lab/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 3389

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=5 \
  CMD ldapsearch -x -H ldap://127.0.0.1:3389 -D "cn=svc-vulnscope-ro,ou=ServiceAccounts,dc=vulnscope,dc=lab" -w "LabReadOnlyAudit2026!" -b "dc=vulnscope,dc=lab" "(objectClass=organizationalUnit)" dn > /dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
