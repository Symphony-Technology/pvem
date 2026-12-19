# pvem AI sandbox: everything goes through the egress proxy
if [ "$(id -u)" = 0 ]; then p=http://127.0.0.1:3129; else p=http://127.0.0.1:3128; fi
export http_proxy=$p https_proxy=$p HTTP_PROXY=$p HTTPS_PROXY=$p no_proxy=localhost,127.0.0.1 NO_PROXY=localhost,127.0.0.1
unset p
