#!/bin/sh
set -eu

if [ "$#" -gt 0 ]; then
  exec /usr/local/bin/dell-multi-fan-controller "$@"
fi

OPTIONS_FILE="/data/options.json"
mkdir -p /config /data/logs

CONFIG_FILE="servers.json"
DEMO_MODE="false"
MQTT_AUTO_DISCOVER="true"
MQTT_ALLOW_CONTROL_OPT="false"
MQTT_DISCOVERY_PREFIX_OPT="homeassistant"
MQTT_TOPIC_PREFIX_OPT="dell_fan_controller"

if [ -f "${OPTIONS_FILE}" ]; then
  CONFIG_FILE="$(jq -r '.config_file // "servers.json"' "${OPTIONS_FILE}")"
  DEMO_MODE="$(jq -r 'if .demo_mode == true then "true" else "false" end' "${OPTIONS_FILE}")"
  MQTT_AUTO_DISCOVER="$(jq -r 'if .mqtt_auto_discover_broker == false then "false" else "true" end' "${OPTIONS_FILE}")"
  MQTT_ALLOW_CONTROL_OPT="$(jq -r 'if .mqtt_allow_control == true then "true" else "false" end' "${OPTIONS_FILE}")"
  MQTT_DISCOVERY_PREFIX_OPT="$(jq -r '.mqtt_discovery_prefix // "homeassistant"' "${OPTIONS_FILE}")"
  MQTT_TOPIC_PREFIX_OPT="$(jq -r '.mqtt_topic_prefix // "dell_fan_controller"' "${OPTIONS_FILE}")"

  env_count="$(jq -r '(.env_vars // []) | length' "${OPTIONS_FILE}")"
  idx=0
  while [ "${idx}" -lt "${env_count}" ]; do
    env_name="$(jq -r --argjson i "${idx}" '.env_vars[$i].name // empty' "${OPTIONS_FILE}")"
    env_val="$(jq -r --argjson i "${idx}" '.env_vars[$i].value // empty' "${OPTIONS_FILE}")"
    case "${env_name}" in
      ''|[0-9]*|*[!A-Za-z0-9_]*)
        echo "Warning: ignoring invalid env_vars entry name '${env_name}'" >&2
        ;;
      *)
        export "${env_name}=${env_val}"
        ;;
    esac
    idx=$((idx + 1))
  done
fi

# Normalize config_file relative to /config and reject path traversal.
CONFIG_FILE="${CONFIG_FILE#/}"
case "${CONFIG_FILE}" in
  ""|*..* )
    echo "Error: config_file must be a relative filename inside /config (got '${CONFIG_FILE}')" >&2
    exit 1
    ;;
esac

if [ "${MQTT_AUTO_DISCOVER}" = "true" ] && [ -n "${SUPERVISOR_TOKEN:-}" ] && [ -z "${MQTT_HOST:-}" ]; then
  mqtt_json="$(curl -fsS --max-time 5 \
    -H "Authorization: Bearer ${SUPERVISOR_TOKEN}" \
    "http://supervisor/services/mqtt" 2>/dev/null || true)"
  if [ -n "${mqtt_json}" ] && [ "$(printf '%s' "${mqtt_json}" | jq -r '.result // empty' 2>/dev/null || true)" = "ok" ]; then
    svc_host="$(printf '%s' "${mqtt_json}" | jq -r '.data.host // empty')"
    svc_port="$(printf '%s' "${mqtt_json}" | jq -r '.data.port // 1883')"
    svc_user="$(printf '%s' "${mqtt_json}" | jq -r '.data.username // empty')"
    svc_pass="$(printf '%s' "${mqtt_json}" | jq -r '.data.password // empty')"
    if [ -n "${svc_host}" ]; then
      export MQTT_HOST="${svc_host}"
      export MQTT_PORT="${svc_port}"
      if [ -n "${svc_user}" ]; then
        export MQTT_USERNAME="${svc_user}"
      fi
      if [ -n "${svc_pass}" ]; then
        export MQTT_PASSWORD="${svc_pass}"
      fi
      echo "Auto-discovered Home Assistant MQTT service at ${MQTT_HOST}:${MQTT_PORT} (user=${svc_user:-none})"
    fi
  fi
fi

if [ -n "${MQTT_HOST:-}" ]; then
  export MQTT_DISCOVERY_PREFIX="${MQTT_DISCOVERY_PREFIX:-${MQTT_DISCOVERY_PREFIX_OPT}}"
  export MQTT_TOPIC_PREFIX="${MQTT_TOPIC_PREFIX:-${MQTT_TOPIC_PREFIX_OPT}}"
  export MQTT_ALLOW_CONTROL="${MQTT_ALLOW_CONTROL:-${MQTT_ALLOW_CONTROL_OPT}}"
fi

export WEB_UI_BIND="0.0.0.0:8080"

if [ "${DEMO_MODE}" = "true" ]; then
  echo "Starting Dell Multi-Fan Controller in Demo Mode (simulated fleet, no IPMI calls)."
  exec /usr/local/bin/dell-multi-fan-controller --demo-ui --web-ui-bind 0.0.0.0:8080
fi

export CONFIG_PATH="/config/${CONFIG_FILE}"
exec /usr/local/bin/dell-multi-fan-controller --config "${CONFIG_PATH}" --web-ui-bind 0.0.0.0:8080
