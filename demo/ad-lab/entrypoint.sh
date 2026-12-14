#!/bin/sh
set -e

: "${AD_LAB_BIND_PASSWORD:?AD_LAB_BIND_PASSWORD must be set in .env or container environment}"
: "${AD_LAB_ADMIN_PASSWORD:?AD_LAB_ADMIN_PASSWORD must be set in .env or container environment}"

mkdir -p /var/lib/ldap /etc/ldap/slapd.d /var/run/slapd
chown -R openldap:openldap /var/lib/ldap /etc/ldap/slapd.d /var/run/slapd

if [ ! -f /var/lib/ldap/.seeded ]; then
  rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*

  ADMIN_HASH="$(slappasswd -s "$AD_LAB_ADMIN_PASSWORD")"
  BIND_HASH="$(slappasswd -s "$AD_LAB_BIND_PASSWORD")"

  cat << EOF > /tmp/init_config.ldif
dn: cn=config
objectClass: olcGlobal
cn: config
olcPidFile: /var/run/slapd/slapd.pid
olcArgsFile: /var/run/slapd/slapd.args

dn: cn=module,cn=config
objectClass: olcModuleList
cn: module
olcModulePath: /usr/lib/ldap
olcModuleLoad: back_mdb

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file:///etc/ldap/schema/core.ldif
include: file:///etc/ldap/schema/cosine.ldif
include: file:///etc/ldap/schema/inetorgperson.ldif
include: file:///etc/ldap/schema/vulnscope-ad.ldif

dn: olcDatabase=mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: mdb
olcSuffix: dc=vulnscope,dc=lab
olcRootDN: cn=admin,dc=vulnscope,dc=lab
olcRootPW: ${ADMIN_HASH}
olcDbDirectory: /var/lib/ldap
olcDbIndex: objectClass eq
olcDbIndex: sAMAccountName eq
olcAccess: to attrs=userPassword
  by self write
  by anonymous auth
  by * none
olcAccess: to *
  by dn.exact="cn=svc-vulnscope-ro,ou=ServiceAccounts,dc=vulnscope,dc=lab" read
  by self read
  by * none
EOF

  sed "s|__AD_LAB_BIND_PASSWORD_HASH__|${BIND_HASH}|g" /etc/ldap/seed.ldif > /tmp/seed_runtime.ldif

  slapadd -n 0 -F /etc/ldap/slapd.d -l /tmp/init_config.ldif
  slapadd -n 1 -F /etc/ldap/slapd.d -l /tmp/seed_runtime.ldif
  rm -f /tmp/init_config.ldif /tmp/seed_runtime.ldif
  chown -R openldap:openldap /var/lib/ldap /etc/ldap/slapd.d
  touch /var/lib/ldap/.seeded
fi

exec slapd -u openldap -g openldap -F /etc/ldap/slapd.d -h "ldap://0.0.0.0:3389/" -d 256
