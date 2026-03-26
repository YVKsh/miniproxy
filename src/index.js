'use strict';

const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_HEADERS_TIMEOUT_MS = 15_000;
const DEFAULT_KEEP_ALIVE_TIMEOUT_MS = 5_000;
const DEFAULT_SOCKET_IDLE_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_HEADERS_COUNT = 100;
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

function log(level, message, extra = undefined) {
  const record = {
    ts: new Date().toISOString(),
    level,
    message
  };

  if (extra !== undefined) {
    record.extra = extra;
  }

  process.stdout.write(`${JSON.stringify(record)}\n`);
}

function fail(message) {
  throw new Error(message);
}

function requireEnv(name) {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    fail(`Environment variable ${name} is required`);
  }

  return value.trim();
}

function parsePort(name) {
  const value = requireEnv(name);
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail(`Environment variable ${name} must be an integer between 1 and 65535`);
  }

  return port;
}

function parseBooleanEnv(name, defaultValue = false) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return defaultValue;
  }

  const normalized = raw.trim().toLowerCase();
  if (normalized === '1' || normalized === 'true' || normalized === 'yes' || normalized === 'on') {
    return true;
  }

  if (normalized === '0' || normalized === 'false' || normalized === 'no' || normalized === 'off') {
    return false;
  }

  fail(`Environment variable ${name} must be a boolean value`);
}

function normalizeIp(address) {
  if (typeof address !== 'string' || address.length === 0) {
    return null;
  }

  let normalized = address.trim();
  const zoneIndex = normalized.indexOf('%');
  if (zoneIndex !== -1) {
    normalized = normalized.slice(0, zoneIndex);
  }

  if (normalized.startsWith('::ffff:')) {
    const mapped = normalized.slice(7);
    if (net.isIP(mapped) === 4) {
      return mapped;
    }
  }

  return net.isIP(normalized) === 0 ? null : normalized;
}

function parseAllowAddressList() {
  const raw = requireEnv('MINIPROXY_ALLOW_ADDRESS');
  const entries = raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  if (entries.length === 0) {
    fail('Environment variable MINIPROXY_ALLOW_ADDRESS must contain at least one IP address');
  }

  const allowSet = new Set();
  for (const entry of entries) {
    const normalized = normalizeIp(entry);
    if (normalized === null) {
      fail(`MINIPROXY_ALLOW_ADDRESS contains invalid IP address: ${entry}`);
    }

    allowSet.add(normalized);
  }

  return allowSet;
}

function parseConfig() {
  const listenAddress = requireEnv('MINIPROXY_LISTEN_ADDRESS');
  const remoteAddress = requireEnv('MINIPROXY_REMOTE_ADDRESS');
  const listenTlsEnabled = parseBooleanEnv('MINIPROXY_LISTEN_TLS', false);
  const remoteTlsEnabled = parseBooleanEnv('MINIPROXY_REMOTE_TLS', false);

  if (net.isIP(listenAddress) === 0) {
    fail('MINIPROXY_LISTEN_ADDRESS must be a valid IPv4 or IPv6 address');
  }

  const config = {
    listenAddress,
    listenPort: parsePort('MINIPROXY_LISTEN_PORT'),
    listenTlsEnabled,
    remoteAddress,
    remotePort: parsePort('MINIPROXY_REMOTE_PORT'),
    remoteTlsEnabled,
    allowAddresses: parseAllowAddressList()
  };

  if (listenTlsEnabled) {
    const keyPath = requireEnv('MINIPROXY_TLS_KEY_FILE');
    const certPath = requireEnv('MINIPROXY_TLS_CERT_FILE');
    config.listenTls = {
      keyPath,
      certPath,
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath)
    };
  }

  if (remoteTlsEnabled) {
    const configuredServername = process.env.MINIPROXY_REMOTE_SERVERNAME;
    config.remoteServername = configuredServername && configuredServername.trim() !== ''
      ? configuredServername.trim()
      : (net.isIP(remoteAddress) === 0 ? remoteAddress : undefined);
  }

  return config;
}

function isLikelyTlsClientHello(rawPacket) {
  return Buffer.isBuffer(rawPacket) &&
    rawPacket.length >= 3 &&
    rawPacket[0] === 22 &&
    rawPacket[1] === 3 &&
    rawPacket[2] >= 1 &&
    rawPacket[2] <= 4;
}

function getUpstreamModule(config) {
  return config.remoteTlsEnabled ? https : http;
}

function createServerOptions(config) {
  const common = {
    requireHostHeader: true,
    insecureHTTPParser: false
  };

  if (!config.listenTlsEnabled) {
    return common;
  }

  return {
    ...common,
    key: config.listenTls.key,
    cert: config.listenTls.cert
  };
}

function shouldAllowPeer(remoteAddress, allowAddresses) {
  const normalized = normalizeIp(remoteAddress);
  return normalized !== null && allowAddresses.has(normalized);
}

function formatAuthority(address, port) {
  return net.isIP(address) === 6 ? `[${address}]:${port}` : `${address}:${port}`;
}

function formatHostHeader(address, port, tlsEnabled) {
  const defaultPort = tlsEnabled ? 443 : 80;
  if (port === defaultPort) {
    return net.isIP(address) === 6 ? `[${address}]` : address;
  }

  return formatAuthority(address, port);
}

function sanitizeUrlForLog(url) {
  if (typeof url !== 'string' || url.length === 0) {
    return '/';
  }

  const queryIndex = url.indexOf('?');
  return queryIndex === -1 ? url : url.slice(0, queryIndex);
}

function isOriginFormPath(url) {
  return typeof url === 'string' && url.startsWith('/');
}

function buildUpstreamHeaders(headers, config) {
  const result = {};

  for (const [name, value] of Object.entries(headers)) {
    const lowerName = name.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lowerName) || lowerName === 'host') {
      continue;
    }

    result[name] = value;
  }

  const hostName = config.remoteServername || config.remoteAddress;
  result.Host = formatHostHeader(hostName, config.remotePort, config.remoteTlsEnabled);
  result.Connection = 'close';
  return result;
}

function stripHopByHopHeaders(headers) {
  const result = {};

  for (const [name, value] of Object.entries(headers)) {
    if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase())) {
      result[name] = value;
    }
  }

  result.Connection = 'close';
  return result;
}

function respondBadGateway(res, details) {
  if (res.headersSent) {
    res.destroy();
    return;
  }

  res.writeHead(502, {
    'content-type': 'text/plain; charset=utf-8',
    connection: 'close'
  });
  res.end('Bad Gateway');
  log('warn', 'Upstream request failed', details);
}

function createProxyServer(config) {
  const serverFactory = config.listenTlsEnabled ? https : http;
  const upstreamModule = getUpstreamModule(config);
  const server = serverFactory.createServer(
    createServerOptions(config),
    (req, res) => {
      if (!shouldAllowPeer(req.socket.remoteAddress, config.allowAddresses)) {
        req.destroy();
        return;
      }

      if (!isOriginFormPath(req.url)) {
        res.writeHead(400, {
          'content-type': 'text/plain; charset=utf-8',
          connection: 'close'
        });
        res.end('Bad Request');
        log('warn', 'Rejected non origin-form request target', {
          clientIp: normalizeIp(req.socket.remoteAddress),
          method: req.method,
          url: sanitizeUrlForLog(req.url)
        });
        return;
      }

      const upstream = upstreamModule.request({
        host: config.remoteAddress,
        port: config.remotePort,
        method: req.method,
        path: req.url,
        headers: buildUpstreamHeaders(req.headers, config),
        servername: config.remoteServername
      });

      let upstreamFinished = false;

      upstream.setTimeout(DEFAULT_SOCKET_IDLE_TIMEOUT_MS, () => {
        upstream.destroy(new Error('Upstream socket timeout'));
      });

      upstream.on('response', (upstreamRes) => {
        upstreamFinished = true;
        res.writeHead(
          upstreamRes.statusCode || 502,
          upstreamRes.statusMessage,
          stripHopByHopHeaders(upstreamRes.headers)
        );
        upstreamRes.pipe(res);
      });

      upstream.on('error', (error) => {
        if (!upstreamFinished) {
          respondBadGateway(res, {
            error: error.message,
            method: req.method,
            url: req.url
          });
        } else {
          res.destroy(error);
        }
      });

      req.on('aborted', () => {
        upstream.destroy(new Error('Client aborted request'));
      });

      req.on('error', (error) => {
        upstream.destroy(error);
      });

      res.on('close', () => {
        if (!upstreamFinished && !upstream.destroyed) {
          upstream.destroy(new Error('Client connection closed before upstream response'));
        }
      });

      req.pipe(upstream);

      log('info', 'Proxy request', {
        clientIp: normalizeIp(req.socket.remoteAddress),
        method: req.method,
        url: sanitizeUrlForLog(req.url)
      });
    }
  );

  server.requestTimeout = DEFAULT_REQUEST_TIMEOUT_MS;
  server.headersTimeout = DEFAULT_HEADERS_TIMEOUT_MS;
  server.keepAliveTimeout = DEFAULT_KEEP_ALIVE_TIMEOUT_MS;
  server.maxHeadersCount = DEFAULT_MAX_HEADERS_COUNT;

  server.on('connection', (socket) => {
    socket.setTimeout(DEFAULT_SOCKET_IDLE_TIMEOUT_MS);

    if (!shouldAllowPeer(socket.remoteAddress, config.allowAddresses)) {
      log('warn', 'Dropping unauthorized connection', {
        clientIp: normalizeIp(socket.remoteAddress)
      });
      socket.destroy();
      return;
    }

    socket.on('timeout', () => {
      socket.destroy();
    });
  });

  server.on('clientError', (error, socket) => {
    const extra = {
      error: error.message,
      clientIp: normalizeIp(socket.remoteAddress)
    };

    if (isLikelyTlsClientHello(error.rawPacket)) {
      extra.hint = 'Client appears to be using TLS against a plain HTTP listener. Enable MINIPROXY_LISTEN_TLS or change the client URL scheme to http.';
    }

    log('warn', 'Client protocol error', {
      ...extra
    });
    socket.destroy();
  });

  server.on('connect', (req, socket) => {
    log('warn', 'Rejected CONNECT request', {
      clientIp: normalizeIp(socket.remoteAddress),
      url: sanitizeUrlForLog(req.url)
    });
    socket.destroy();
  });

  server.on('upgrade', (req, socket) => {
    log('warn', 'Rejected upgrade request', {
      clientIp: normalizeIp(socket.remoteAddress),
      url: sanitizeUrlForLog(req.url)
    });
    socket.destroy();
  });

  return server;
}

function main() {
  try {
    const config = parseConfig();
    const server = createProxyServer(config);

    server.listen(config.listenPort, config.listenAddress, () => {
      log('info', 'MiniProxy started', {
        listenAddress: config.listenAddress,
        listenPort: config.listenPort,
        listenTlsEnabled: config.listenTlsEnabled,
        remoteAddress: config.remoteAddress,
        remotePort: config.remotePort,
        remoteTlsEnabled: config.remoteTlsEnabled,
        allowAddresses: Array.from(config.allowAddresses)
      });
    });

    process.on('SIGINT', () => {
      log('info', 'Shutdown requested', { signal: 'SIGINT' });
      server.close(() => process.exit(0));
    });

    process.on('SIGTERM', () => {
      log('info', 'Shutdown requested', { signal: 'SIGTERM' });
      server.close(() => process.exit(0));
    });
  } catch (error) {
    log('error', 'Startup failed', {
      error: error instanceof Error ? error.message : String(error)
    });
    process.exit(1);
  }
}

main();
