#!/bin/sh
# Runs INSIDE the Ceph container (quay.io/ceph/ceph): a throwaway single-node cluster (one monitor, one memstore OSD, no
# authentication) and a RADOS Gateway on port 8000 with one S3 user. Nothing here is secure; it exists for the test.
# The RGW options for SSE-KMS are not set here: the test adds them in /etc/ceph/ceph.conf and restarts the gateway.
set -eu
FSID="$(cat /proc/sys/kernel/random/uuid)"
mkdir -p /var/lib/ceph/mon/ceph-a /var/lib/ceph/osd/ceph-0 /var/log/ceph /var/run/ceph /var/lib/ceph/radosgw/ceph-rgw.test
cat > /etc/ceph/ceph.conf <<CONF
[global]
fsid = $FSID
mon_initial_members = a
mon_host = 127.0.0.1
auth_cluster_required = none
auth_service_required = none
auth_client_required = none
osd_pool_default_size = 1
osd_pool_default_min_size = 1
osd_pool_default_pg_num = 8
osd_pool_default_pgp_num = 8
mon_allow_pool_size_one = true
mon_data_avail_crit = 1
mon_data_avail_warn = 2
mon_warn_on_pool_no_redundancy = false
osd_objectstore = memstore
memstore_device_bytes = 1073741824
osd_crush_chooseleaf_type = 0
mon_max_pg_per_osd = 1000
log_to_stderr = false
log_file = /var/log/ceph/\$name.log
[client.rgw.test]
rgw_frontends = beast port=8000
rgw_dns_name = ${DNS_NAME:-localhost}
rgw_enable_usage_log = false
rgw_crypt_require_ssl = false
CONF
monmaptool --create --add a 127.0.0.1 --fsid "$FSID" /tmp/monmap >/dev/null
ceph-mon --mkfs -i a --monmap /tmp/monmap --setuser root --setgroup root
ceph-mon -i a --setuser root --setgroup root
for i in $(seq 1 30); do ceph -s >/dev/null 2>&1 && break; sleep 1; done
OSD_UUID="$(cat /proc/sys/kernel/random/uuid)"
ceph osd create "$OSD_UUID" >/dev/null
ceph-osd -i 0 --mkfs --osd-uuid "$OSD_UUID" --setuser root --setgroup root >/dev/null 2>&1
ceph-osd -i 0 --setuser root --setgroup root
for i in $(seq 1 60); do ceph osd stat 2>/dev/null | grep -q '1 up' && break; sleep 1; done
ceph osd stat
# The gateway cannot create its pools in time on a new cluster ("Numerical result out of range"); create them first.
for i in $(seq 1 60); do ceph osd pool create probe 8 8 >/dev/null 2>&1 && break; sleep 1; done
for p in .rgw.root default.rgw.log default.rgw.control default.rgw.meta default.rgw.buckets.index default.rgw.buckets.data default.rgw.buckets.non-ec; do
  ceph osd pool create "$p" 8 8 --yes-i-really-mean-it >/dev/null
  ceph osd pool application enable "$p" rgw >/dev/null
done
cp /etc/ceph/ceph.conf /etc/ceph/ceph.base
# the gateway restarts itself when the test changes its configuration
cat > /usr/local/bin/rgw-start <<'RGW'
#!/bin/sh
pkill -x radosgw 2>/dev/null; sleep 1
nohup radosgw -n client.rgw.test --setuser root --setgroup root -f >/var/log/ceph/radosgw.out 2>&1 &
RGW
chmod +x /usr/local/bin/rgw-start
rgw-start
for i in $(seq 1 90); do curl -sf http://127.0.0.1:8000/ >/dev/null 2>&1 && break; sleep 1; done
radosgw-admin -n client.rgw.test user create --uid=e2e --display-name=e2e --access-key="$ACCESS_KEY" --secret="$SECRET_KEY" >/dev/null
echo ceph-ready
