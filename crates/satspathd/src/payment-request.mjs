const REQUEST_PATH = '/v1/payment-request';
const MAX_AMOUNT_SATS = 2_100_000_000_000_000;
const MAX_FEE_BOOK_BYTES = 65_536;
const NETWORKS = new Set(['mainnet', 'testnet', 'signet', 'regtest', 'mutinynet']);

function wholeSats(value) {
  const amount = Number(value);
  if (!/^[0-9]+$/.test(value) || amount < 1 || amount > MAX_AMOUNT_SATS) {
    throw new Error('Enter a valid whole amount in sats.');
  }
  return amount;
}

export function parsePaymentRequest(value) {
  let url;
  try { url = new URL(value); }
  catch { throw new Error('Paste or scan a SatsPath request link.'); }
  const fields = new URLSearchParams(url.hash.slice(1));
  const recipient = fields.get('recipient');
  const network = fields.get('network');
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      fields.size !== 4 || fields.get('satspath-request') !== '1' ||
      !/^[a-z0-9_-]+@[a-z0-9.-]+\.[a-z0-9-]+$/i.test(recipient ?? '') ||
      recipient.length > 240 || !NETWORKS.has(network)) {
    throw new Error('This is not a valid SatsPath payment request.');
  }
  return { recipient, amount_sats: wholeSats(fields.get('sats') ?? ''), network };
}

const secondsNow = () => Math.floor(Date.now() / 1000);
const formatSats = (msats) => (msats / 1000).toLocaleString(undefined, { maximumFractionDigits: 3 });

export function initPaymentRequests({ $, apiFetch, show, hide, openPay }) {
  let request, prepared, feeBook, selection, revision = 0, expiresTimer, walletInstruction;
  let shareRevision = 0;
  const status = $('request-status');
  const camera = $('request-camera');
  let scanRevision = 0, stream;
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });

  async function post(action, body) {
    const response = await apiFetch(REQUEST_PATH + action, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    const result = await response.json();
    if (!response.ok || result.error) throw new Error(result.error || 'Payment request failed.');
    return result;
  }

  function clearSelection() {
    clearTimeout(expiresTimer);
    selection = walletInstruction = undefined;
    $('request-selection').textContent = '';
    hide($('request-confirm'));
    hide($('request-wallet'));
    $('request-wallet-qr').replaceChildren();
  }

  function clearPreparation() {
    revision++;
    prepared = feeBook = undefined;
    clearSelection();
    $('request-routes').replaceChildren();
    $('request-fees').value = '';
    hide($('request-estimates'));
    status.textContent = '';
  }

  function stopCamera() {
    scanRevision++;
    stream?.getTracks().forEach(track => track.stop());
    stream = undefined;
    camera.srcObject = null;
    camera.hidden = true;
    $('request-scan').textContent = 'Scan QR';
  }

  function review(value) {
    stopCamera();
    clearPreparation();
    request = undefined;
    hide($('request-details'));
    try {
      request = parsePaymentRequest(value);
      $('request-recipient').textContent = request.recipient;
      $('request-amount').textContent = request.amount_sats.toLocaleString() + ' sats';
      $('request-network').textContent = 'Network · ' + request.network;
      show($('request-details'));
    } catch (error) { status.textContent = error.message; }
  }

  function open(value) {
    openPay();
    $('request-link').value = value;
    review(value);
  }

  $('request-link').addEventListener('input', () => {
    stopCamera();
    request = undefined;
    clearPreparation();
    hide($('request-details'));
  });
  $('request-review').addEventListener('click', () => review($('request-link').value.trim()));
  for (const id of ['request-onchain', 'request-lightning', 'request-ark-server', 'request-ark-operator']) {
    $(id).addEventListener('input', clearPreparation);
  }

  async function decoder() {
    await import('/jsqr.js');
    return globalThis.jsQR;
  }

  function decodeFrame(decode, source, width, height) {
    if (!width || !height) return;
    const scale = Math.min(1, 1200 / Math.max(width, height));
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    context.drawImage(source, 0, 0, canvas.width, canvas.height);
    const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
    return decode(pixels.data, pixels.width, pixels.height)?.data;
  }

  $('request-scan').addEventListener('click', async () => {
    if ($('request-scan').textContent === 'Stop scanner') { stopCamera(); return; }
    const attempt = ++scanRevision;
    $('request-scan').textContent = 'Stop scanner';
    status.textContent = '';
    try {
      if (!navigator.mediaDevices?.getUserMedia) throw new Error('Camera access requires HTTPS or a loopback dashboard. You can choose a QR image.');
      const decode = await decoder();
      if (attempt !== scanRevision) return;
      const granted = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
      if (attempt !== scanRevision) {
        granted.getTracks().forEach(track => track.stop());
        return;
      }
      stream = granted;
      camera.srcObject = stream;
      camera.hidden = false;
      await camera.play();
      const scan = () => {
        if (attempt !== scanRevision) return;
        try {
          const value = decodeFrame(decode, camera, camera.videoWidth, camera.videoHeight);
          if (value) { open(value); return; }
          setTimeout(scan, 180);
        } catch {
          stopCamera();
          status.textContent = 'Could not scan the camera image. Choose a QR image instead.';
        }
      };
      scan();
    } catch (error) {
      if (attempt !== scanRevision) return;
      stopCamera();
      status.textContent = error.name === 'Error' ? error.message : 'Could not start the camera. Choose a QR image instead.';
    }
  });

  $('request-image').addEventListener('change', async event => {
    const [file] = event.target.files;
    event.target.value = '';
    if (!file) return;
    stopCamera();
    const attempt = scanRevision;
    try {
      if (file.size > 10 * 1024 * 1024) throw new Error('Choose an image up to 10 MiB.');
      const decode = await decoder();
      const image = await createImageBitmap(file);
      try {
        if (attempt !== scanRevision) return;
        const value = decodeFrame(decode, image, image.width, image.height);
        if (!value) throw new Error('No QR was found in this image.');
        open(value);
      } finally { image.close(); }
    } catch (error) {
      if (attempt === scanRevision) status.textContent = error.message;
    }
  });

  function payerWallet() {
    return {
      onchain: $('request-onchain').checked,
      lightning: $('request-lightning').checked,
      ark_server: $('request-ark-server').value.trim() || null,
      ark_operator: $('request-ark-operator').value.trim() || null,
    };
  }

  function showRoutes(reasons, routes) {
    const lines = reasons.concat(routes.map(route => {
      const fee = route.total_fee_msats == null ? '' : ' · ' + formatSats(route.total_fee_msats) + ' sats';
      return route.rail + fee + ' · ' + route.reason;
    }));
    $('request-routes').replaceChildren(...lines.map(text => {
      const item = document.createElement('li');
      item.textContent = text;
      return item;
    }));
  }

  function showUnquotedRoutes() {
    if (!prepared) return;
    const { candidates, rejected } = prepared.handoffs;
    showRoutes(rejected, candidates.map(candidate => ({
      rail: candidate.handoff.selected_method.type,
      reason: candidate.expires_at != null && candidate.expires_at <= secondsNow()
        ? 'Payment instruction expired. Prepare again.'
        : 'Missing quote for this exact instruction',
    })));
  }

  $('request-prepare').addEventListener('click', async () => {
    if (!request) return;
    clearPreparation();
    const attempt = revision;
    const button = $('request-prepare');
    button.disabled = true;
    status.textContent = 'Verifying DNSSEC, signed profile and payment methods…';
    try {
      const sender = payerWallet();
      if (!sender.onchain && !sender.lightning && !sender.ark_server && !sender.ark_operator) {
        throw new Error('Select the rails your external wallet can pay with.');
      }
      const result = await post('/prepare', { request, sender });
      if (attempt !== revision) return;
      prepared = result;
      showUnquotedRoutes();
      if (result.handoffs.candidates.length) {
        show($('request-estimates'));
        status.textContent = 'Download the instructions and import total fees quoted by your wallet for those exact instructions.';
      } else { status.textContent = 'No compatible verified direct route.'; }
    } catch (error) {
      if (attempt === revision) status.textContent = error.message;
    } finally { button.disabled = false; }
  });

  $('request-download').addEventListener('click', () => {
    if (!prepared) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(prepared.handoffs, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'satspath-handoffs.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  function expireAt(expiresAt) {
    clearTimeout(expiresTimer);
    expiresTimer = setTimeout(() => {
      clearSelection();
      showUnquotedRoutes();
      status.textContent = 'Quote or payment instruction expired. Import fresh estimates, or prepare again if the instruction expired.';
    }, Math.max(0, expiresAt * 1000 - Date.now()));
  }

  $('request-fees').addEventListener('change', async event => {
    const [file] = event.target.files;
    event.target.value = '';
    if (!file || !prepared) return;
    const attempt = ++revision;
    clearSelection();
    showUnquotedRoutes();
    feeBook = undefined;
    try {
      if (file.size > MAX_FEE_BOOK_BYTES) throw new Error('Choose a fee book up to 64 KiB.');
      const book = JSON.parse(await file.text());
      if (attempt !== revision) return;
      const result = await post('/compare', { draft_id: prepared.draft_id, book });
      if (attempt !== revision) return;
      feeBook = book;
      selection = result.selection;
      showRoutes(prepared.handoffs.rejected, result.routes);
      if (!selection) {
        status.textContent = 'No valid comparable quote. Request fresh estimates.';
        return;
      }
      $('request-selection').textContent = selection.rail + ' · Total fee ' + formatSats(selection.total_fee_msats) +
        ' sats · ' + selection.fee_source + ' · Valid until ' + new Date(selection.fee_expires_at * 1000).toLocaleTimeString();
      status.textContent = 'Review the fee before opening your external wallet to authorize the payment.';
      show($('request-confirm'));
      expireAt(selection.fee_expires_at);
    } catch (error) {
      if (attempt === revision) status.textContent = error.message;
    }
  });

  $('request-confirm').addEventListener('click', async () => {
    if (!selection || !feeBook || !prepared) return;
    const attempt = revision;
    const selected = selection;
    const button = $('request-confirm');
    button.disabled = true;
    status.textContent = 'Rechecking payment instruction and quote…';
    try {
      if (selected.fee_expires_at <= secondsNow()) throw new Error('Quote expired. Request a new quote.');
      const result = await post('/confirm', {
        quote: { draft_id: prepared.draft_id, book: feeBook }, selection: selected,
      });
      if (attempt !== revision || selection !== selected) return;
      if (result.expires_at <= secondsNow()) throw new Error('Quote expired. Request a new quote.');
      if (!/^(bitcoin|lightning):[^\s]+$/i.test(result.wallet_uri)) throw new Error('Invalid wallet instruction.');
      walletInstruction = result;
      $('request-wallet-qr').innerHTML = result.qr_svg;
      show($('request-wallet'));
      status.textContent = 'Approve in your external wallet. You can also scan this wallet QR or copy the instruction.';
      expireAt(result.expires_at);
      window.open(result.wallet_uri, '_blank', 'noopener');
    } catch (error) {
      if (attempt !== revision) return;
      clearSelection();
      showUnquotedRoutes();
      status.textContent = error.message;
    } finally { button.disabled = false; }
  });

  $('request-wallet-copy').addEventListener('click', async () => {
    if (!walletInstruction || walletInstruction.expires_at <= secondsNow()) return;
    try {
      await navigator.clipboard.writeText(walletInstruction.wallet_uri);
      status.textContent = 'Payment instruction copied.';
    } catch { status.textContent = 'Clipboard unavailable. Scan the wallet QR instead.'; }
  });

  function clearShare() {
    shareRevision++;
    hide($('r-share-card'));
    $('r-share-qr').replaceChildren();
    $('r-share-link').value = '';
    $('r-share-status').textContent = '';
  }

  $('r-amount').addEventListener('input', clearShare);
  $('r-share').addEventListener('click', async () => {
    clearShare();
    const attempt = shareRevision;
    $('r-share').disabled = true;
    try {
      const amount_sats = wholeSats($('r-amount').value);
      const result = await post('', { amount_sats });
      if (attempt !== shareRevision) return;
      $('r-share-link').value = result.link;
      $('r-share-qr').innerHTML = result.qr_svg;
      show($('r-share-card'));
    } catch (error) {
      if (attempt === shareRevision) $('r-share-status').textContent = error.message;
    } finally { $('r-share').disabled = false; }
  });

  $('r-share-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('r-share-link').value);
      $('r-share-status').textContent = 'Request link copied.';
    } catch {
      $('r-share-link').select();
      $('r-share-status').textContent = 'Clipboard unavailable. Copy the selected link.';
    }
  });

  return { open, stopCamera, lock() { clearPreparation(); clearShare(); stopCamera(); } };
}
