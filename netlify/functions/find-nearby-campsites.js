// netlify/functions/find-nearby-campsites.js
//
// Serverless helper for the "AI Toer Beplanner" (AI Tour Planner): when the
// local campsite database and the built-in town gazetteer BOTH have weak or
// no confidence about where a typed town/place actually is, this endpoint
// asks Claude (with the web_search tool, same pattern as campsite-info.js)
// to (a) independently confirm the real-world coordinates of the place, and
// (b) suggest a few REAL, named campsites/caravan parks/resorts near it that
// may not be in NAYELA's own database yet.
//
// This mirrors campsite-info.js closely on purpose -- same Firebase-login
// gate (no npm deps, deployable via plain drag-and-drop), same Claude model
// + web_search tool, same "never silently invent details" instruction. The
// front-end only calls this when its own local matching is already unsure
// (see findTownCandidates() in index.html), never automatically for every
// town, to keep this predictable in cost and latency -- exactly like the
// existing per-stop "Genereer met AI" button.

var crypto = require('crypto');

var FIREBASE_PROJECT_ID = 'nayela-camping';
var GOOGLE_CERTS_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

var certsCache = null;
var certsCacheExpiry = 0;

async function getGoogleCerts() {
  var now = Date.now();
  if (certsCache && now < certsCacheExpiry) return certsCache;
  var resp = await fetch(GOOGLE_CERTS_URL);
  if (!resp.ok) throw new Error('Could not fetch Google public certs');
  certsCache = await resp.json();
  certsCacheExpiry = now + 60 * 60 * 1000;
  return certsCache;
}

function base64UrlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64');
}

async function verifyFirebaseIdToken(idToken) {
  var parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  var headerB64 = parts[0], payloadB64 = parts[1], signatureB64 = parts[2];
  var header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
  var payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  if (header.alg !== 'RS256') throw new Error('Unexpected token algorithm');
  var certs = await getGoogleCerts();
  var cert = certs[header.kid];
  if (!cert) throw new Error('Unknown signing key (token may be forged or expired keys were used)');
  var verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(headerB64 + '.' + payloadB64);
  var signatureValid = verifier.verify(cert, base64UrlDecode(signatureB64));
  if (!signatureValid) throw new Error('Invalid token signature');
  var now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp < now) throw new Error('Token expired');
  if (typeof payload.iat !== 'number' || payload.iat > now + 300) throw new Error('Token issued in the future');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('Token was not issued for this app');
  if (payload.iss !== 'https://securetoken.google.com/' + FIREBASE_PROJECT_ID) throw new Error('Unexpected token issuer');
  if (!payload.sub) throw new Error('Token missing subject');
  return payload;
}

exports.handler = async function (event) {
  var authHeader = (event.headers && (event.headers.authorization || event.headers.Authorization)) || '';
  if (!authHeader.toLowerCase().startsWith('bearer ')) {
    return { statusCode: 401, body: JSON.stringify({ error: 'Please log in to use this.' }) };
  }
  var idToken = authHeader.slice(7).trim();
  try {
    await verifyFirebaseIdToken(idToken);
  } catch (e) {
    return { statusCode: 401, body: JSON.stringify({ error: 'Your login has expired. Please log in again.' }) };
  }

  var apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: 'ANTHROPIC_API_KEY is not set on this Netlify site (Site settings → Environment variables).' })
    };
  }

  var body;
  try { body = JSON.parse(event.body || '{}'); }
  catch (e) { return { statusCode: 400, body: JSON.stringify({ error: 'Invalid request body' }) }; }

  var town = (body.town || '').trim();
  var countryHint = (body.countryHint || '').trim(); // e.g. "South Africa" -- from the previous/next resolved stop, when known
  var lang = body.lang === 'en' ? 'en' : 'af';
  if (!town) return { statusCode: 400, body: JSON.stringify({ error: 'Missing town' }) };

  var whereBits = countryHint ? (town + ', ' + countryHint) : (town + ' (Suider-Afrika: Suid-Afrika, Namibië, Botswana, Zimbabwe of Mosambiek)');

  var promptAf =
    'Doen \'n internetsoektog om "' + town + '" te vind as \'n plek in Suider-Afrika (Suid-Afrika, Namibië, Botswana, Zimbabwe of Mosambiek) -- dit kan \'n dorp, plaas, private reservaat of bekende kampeerarea wees, nie noodwendig \'n groot dorp nie. ' +
    (countryHint ? 'Dit is waarskynlik naby ' + countryHint + ', aangesien dit deel is van \'n reisroete wat daar verbygaan -- gebruik dit om tussen gelyknamige plekke te kies. ' : '') +
    'Soek dan spesifiek vir regte, byname genoemde kampeerterreine, karavaanparke, oornagfasiliteite of rusoorde WERKLIK naby hierdie spesifieke plek (nie net enige plek met \'n soortgelyke naam elders in die land nie). ' +
    'Antwoord dan in PRESIES hierdie formaat, een reël per item, niks anders nie (geen inleiding, geen opsomming):\n\n' +
    'PLEK: <beste skatting van die GPS-koördinate van "' + town + '" self, as "lat,lng" met 3-4 desimale -- of "ONBEKEND" as \'n internetsoektog dit nie kon bevestig nie>\n' +
    'KAMP: <naam> | <dorp of area naam> | <GPS "lat,lng" indien bekend, anders leeg> | <kort rede, bv. "5km van die dorp, aan die rivier">\n' +
    '(herhaal die KAMP-reël vir tot 5 plekke, van naaste eerste; as absoluut niks gevind kon word nie, los KAMP-reëls heeltemal uit)\n\n' +
    'BELANGRIK: verzin nooit \'n GPS-koördinaat of kampeerterrein-naam as die internetsoektog dit nie werklik bevestig het nie -- los eerder "ONBEKEND" of die hele reël uit. Wees eerlik as min of niks gevind is nie.';

  var promptEn =
    'Do a web search to find "' + town + '" as a place in Southern Africa (South Africa, Namibia, Botswana, Zimbabwe or Mozambique) -- it may be a town, farm, private reserve or well-known camping area, not necessarily a large town. ' +
    (countryHint ? 'It is likely near ' + countryHint + ', since it is part of a travel route passing through there -- use that to disambiguate from similarly-named places elsewhere. ' : '') +
    'Then search specifically for real, named campsites, caravan parks, overnight facilities or resorts ACTUALLY near this specific place (not just anywhere with a similar name elsewhere in the country). ' +
    'Then answer in EXACTLY this format, one line per item, nothing else (no introduction, no summary):\n\n' +
    'PLACE: <best estimate of the GPS coordinates of "' + town + '" itself, as "lat,lng" with 3-4 decimals -- or "UNKNOWN" if a web search could not confirm it>\n' +
    'CAMP: <name> | <town or area name> | <GPS "lat,lng" if known, else blank> | <short reason, e.g. "5km from town, on the river">\n' +
    '(repeat the CAMP line for up to 5 places, closest first; if absolutely nothing could be found, omit CAMP lines entirely)\n\n' +
    'IMPORTANT: never invent a GPS coordinate or campsite name if the web search did not actually confirm it -- use "UNKNOWN" or omit the line instead. Be honest if little or nothing was found.';

  var prompt = lang === 'en' ? promptEn : promptAf;

  try {
    var resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 700,
        tools: [{ type: 'web_search_20250305', name: 'web_search', max_uses: 3 }],
        messages: [{ role: 'user', content: prompt }]
      })
    });

    if (!resp.ok) {
      var errText = await resp.text();
      return { statusCode: resp.status, body: JSON.stringify({ error: 'Claude API error', detail: errText }) };
    }

    var data = await resp.json();
    var rawText = (data.content || [])
      .filter(function (block) { return block.type === 'text'; })
      .map(function (block) { return block.text || ''; })
      .join('')
      .trim();

    // Parse the strict line format back into structured data. Anything
    // that doesn't match is simply skipped -- a half-garbled line is not
    // worth failing the whole request over, but it must never be guessed at.
    var placeLL = null;
    var camps = [];
    rawText.split('\n').forEach(function (line) {
      line = line.trim();
      if (!line) return;
      var mPlace = /^PLACE:\s*(.+)$/i.test(line) ? line.match(/^PLACE:\s*(.+)$/i) : line.match(/^PLEK:\s*(.+)$/i);
      if (mPlace) {
        var v = mPlace[1].trim();
        var mLL = v.match(/^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$/);
        if (mLL) placeLL = { lat: parseFloat(mLL[1]), lng: parseFloat(mLL[2]) };
        return;
      }
      var mCamp = line.match(/^(?:CAMP|KAMP):\s*(.+)$/i);
      if (mCamp) {
        var parts = mCamp[1].split('|').map(function (s) { return s.trim(); });
        if (!parts[0]) return;
        var gps = '';
        if (parts[2]) {
          var mg = parts[2].match(/^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$/);
          if (mg) gps = parts[2];
        }
        camps.push({ naam: parts[0], dorp: parts[1] || '', gps: gps, reason: parts[3] || '' });
      }
    });

    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ placeLL: placeLL, camps: camps.slice(0, 5) })
    };
  } catch (e) {
    return { statusCode: 500, body: JSON.stringify({ error: e.message }) };
  }
};
