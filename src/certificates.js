import { createPublicKey } from 'node:crypto';
import { assinar, verificarAssinatura } from './security.js';

// Ordem fixa dos cinco campos para produzir os mesmos bytes ao assinar/verificar.
function corpoEmBytes(body) {
  return Buffer.from(JSON.stringify({
    issuer: body.issuer, publicKey: body.publicKey, subject: body.subject,
    validFrom: body.validFrom, validUntil: body.validUntil,
  }), 'utf8');
}

export function emitirCertificado(identidade, chavePublica, caPrivada, {
  inicio = new Date().toISOString(),
  fim = new Date(Date.now() + 365 * 86400000).toISOString(),
} = {}) {
  const body = {
    subject: identidade, publicKey: chavePublica, issuer: 'CA Academica SA28S',
    validFrom: inicio, validUntil: fim,
  };
  return { body, signature: assinar(corpoEmBytes(body), caPrivada) };
}

export function validarCertificado(certificado, caPublica, agora = Date.now()) {
  const body = certificado?.body;
  if (!body || Object.keys(body).length !== 5
      || !['subject', 'publicKey', 'issuer', 'validFrom', 'validUntil']
        .every((campo) => typeof body[campo] === 'string' && body[campo].length > 0)) {
    throw new Error('Certificado malformado.');
  }
  // caPublica vem do arquivo local de Bob, nunca de uma chave enviada no pacote.
  if (!verificarAssinatura(corpoEmBytes(body), certificado.signature, caPublica)) {
    throw new Error('Certificado adulterado ou assinado por uma CA não confiável.');
  }
  if (body.issuer !== 'CA Academica SA28S' || body.subject !== 'alice') {
    throw new Error('Emissor ou identidade do certificado incorretos.');
  }
  const inicio = Date.parse(body.validFrom);
  const fim = Date.parse(body.validUntil);
  if (!Number.isFinite(inicio) || !Number.isFinite(fim) || inicio >= fim
      || new Date(inicio).toISOString() !== body.validFrom
      || new Date(fim).toISOString() !== body.validUntil) {
    throw new Error('Período de validade inválido.');
  }
  if (agora < inicio) throw new Error('Certificado ainda não é válido.');
  if (agora >= fim) throw new Error('Certificado expirado.');

  let chave;
  try {
    chave = createPublicKey(body.publicKey);
  } catch {
    throw new Error('Chave pública do certificado inválida.');
  }
  if (chave.asymmetricKeyType !== 'rsa' || chave.asymmetricKeyDetails.modulusLength < 3072
      || chave.export({ type: 'spki', format: 'pem' }) !== body.publicKey) {
    throw new Error('Certificado deve conter uma chave pública RSA de pelo menos 3072 bits.');
  }
  return chave;
}
