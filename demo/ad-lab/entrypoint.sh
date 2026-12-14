#!/bin/sh
set -e

mkdir -p /var/lib/ldap /etc/ldap/slapd.d /var/run/slapd
chown -R openldap:openldap /var/lib/ldap /etc/ldap/slapd.d /var/run/slapd

if [ ! -f /var/lib/ldap/.seeded ]; then
  rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*

  cat << 'EOF' > /tmp/init_config.ldif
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
olcRootPW: LabAdminInternalOnly2026!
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

  slapadd -n 0 -F /etc/ldap/slapd.d -l /tmp/init_config.ldif
  slapadd -n 1 -F /etc/ldap/slapd.d -l /etc/ldap/seed.ldif
  rm -f /tmp/init_config.ldif
  chown -R openldap:openldap /var/lib/ldap /etc/ldap/slapd.d
  touch /var/lib/ldap/.seeded
fi

exec slapd -u openldap -g openldap -F /etc/ldap/slapd.d -h "ldap://0.0.0.0:3389/" -d 256
