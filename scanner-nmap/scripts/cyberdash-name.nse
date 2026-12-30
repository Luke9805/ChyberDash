local dns = require "dns"
local ipOps = require "ipOps"
local stdnse = require "stdnse"

description = [[
Chiede a un host il nome con cui si annuncia sulla rete (mDNS, porta UDP 5353): molti dispositivi
domestici non sono nel DNS del router ma rispondono qui. Domande dirette all'host, niente multicast.
]]
categories = {"discovery", "safe"}

hostrule = function(host) return true end

local function ask(host, name)
  local ok, packet = dns.query(name, {
    host = host.ip, port = 5353, dtype = "PTR", retPkt = true, retAll = true,
    sendCount = 1, timeout = 1500, multiple = false,
  })
  if ok and type(packet) == "table" then return packet end
end

local function records(packet)
  local all = {}
  for _, section in ipairs({"answers", "add"}) do
    for _, record in ipairs(packet[section] or {}) do all[#all + 1] = record end
  end
  return all
end

action = function(host)
  -- 1. Nome associato all'indirizzo.
  local reverse = dns.reverse(host.ip)
  local packet = reverse and ask(host, reverse)
  if packet then
    for _, record in ipairs(records(packet)) do
      if record.dtype == dns.types.PTR and record.domain then return record.domain end
    end
  end
  -- 2. Host indicato dai servizi pubblicati (record SRV).
  packet = ask(host, "_services._dns-sd._udp.local")
  if not packet then return end
  local asked = 0
  for _, record in ipairs(records(packet)) do
    if record.dtype == dns.types.PTR and record.domain and asked < 3 then
      asked = asked + 1
      local service = ask(host, record.domain)
      for _, item in ipairs(service and records(service) or {}) do
        if item.dtype == dns.types.SRV and item.SRV and item.SRV.target then return item.SRV.target end
      end
    end
  end
end
