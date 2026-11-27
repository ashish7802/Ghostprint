import type { Stix21Bundle } from '../src/forensics/stixExporter';

const PRIVATE_OR_LOOPBACK_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\.0\.0\.0$/,
  /^\[?::1\]?$/,
  /^\[?fe80:/i,
  /^\[?fc00:/i,
  /^\[?fd/i,
];

export function validateExternalConnectorUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Connector URL is malformed.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Connector URL must use http:// or https://.');
  }
  const host = parsed.hostname.toLowerCase();
  if (PRIVATE_OR_LOOPBACK_PATTERNS.some((re) => re.test(host))) {
    throw new Error('Connector URL target cannot be a loopback, link-local, or private network address.');
  }
  return parsed;
}

export interface ThreatIntelPushResult {
  platform: 'OpenCTI' | 'MISP';
  pushed: boolean;
  statusCode: number;
  message: string;
}

export async function pushBundleToThreatIntel(
  platform: 'OpenCTI' | 'MISP',
  bundle: Stix21Bundle
): Promise<ThreatIntelPushResult> {
  if (platform === 'OpenCTI') {
    const rawUrl = process.env.OPENCTI_URL?.trim();
    const token = process.env.OPENCTI_TOKEN?.trim();
    if (!rawUrl || !token) {
      return {
        platform,
        pushed: false,
        statusCode: 503,
        message:
          'OpenCTI connector is not configured on this server (set OPENCTI_URL and OPENCTI_TOKEN in server environment to enable live push). Download the verified STIX 2.1 bundle directly instead.',
      };
    }

    const baseUrl = validateExternalConnectorUrl(rawUrl);
    const endpoint = new URL('/graphql', baseUrl).toString();
    const mutation = `
      mutation ImportStixBundle($file: Upload!) {
        stixDomainObjectImportPush(file: $file) {
          id
        }
      }
    `;

    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        query: mutation,
        variables: { bundle },
      }),
      signal: AbortSignal.timeout(10000),
    });

    return {
      platform,
      pushed: response.ok,
      statusCode: response.status,
      message: response.ok
        ? `Pushed ${bundle.objects.length} STIX 2.1 objects to OpenCTI.`
        : `OpenCTI rejected push with HTTP ${response.status}.`,
    };
  }

  const rawUrl = process.env.MISP_URL?.trim();
  const apiKey = process.env.MISP_API_KEY?.trim();
  if (!rawUrl || !apiKey) {
    return {
      platform,
      pushed: false,
      statusCode: 503,
      message:
        'MISP connector is not configured on this server (set MISP_URL and MISP_API_KEY in server environment to enable live push). Download the verified STIX 2.1 bundle directly instead.',
    };
  }

  const baseUrl = validateExternalConnectorUrl(rawUrl);
  const endpoint = new URL('/events/upload_stix/2', baseUrl).toString();
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: apiKey,
    },
    body: JSON.stringify(bundle),
    signal: AbortSignal.timeout(10000),
  });

  return {
    platform,
    pushed: response.ok,
    statusCode: response.status,
    message: response.ok
      ? `Pushed ${bundle.objects.length} STIX 2.1 objects to MISP.`
      : `MISP rejected push with HTTP ${response.status}.`,
  };
}
