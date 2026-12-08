import {
  constants, createCipheriv, createDecipheriv, createHash, generateKeyPairSync,
  privateDecrypt, publicEncrypt, randomBytes, sign, timingSafeEqual, verify,
} from 'node:crypto';

export function gerarChaves() {
  return generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

export function assinar(dados, chavePrivada) {
  return sign('sha256', dados, {
    key: chavePrivada, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
  }).toString('base64');
}

export function lerBase64(texto, tamanho) {
  if (typeof texto !== 'string') throw new Error('Campo Base64 ausente.');
  const bytes = Buffer.from(texto, 'base64');
  if (bytes.toString('base64') !== texto || (tamanho !== undefined && bytes.length !== tamanho)) {
    throw new Error('Campo Base64 inválido ou com tamanho incorreto.');
  }
  return bytes;
}

export function verificarAssinatura(dados, assinatura, chavePublica) {
  return verify('sha256', dados, {
    key: chavePublica, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
  }, lerBase64(assinatura));
}

function hash(dados) {
  return createHash('sha256').update(dados).digest();
}

export function criarPacote(mensagem, alicePrivada, bobPublica, certificado) {
  if (typeof mensagem !== 'string' || !mensagem.isWellFormed()) {
    throw new Error('A mensagem deve ser um texto Unicode válido.');
  }
  const texto = Buffer.from(mensagem, 'utf8');
  const resumo = hash(texto);
  const assinatura = assinar(resumo, alicePrivada);
  const chave = randomBytes(32);
  const iv = randomBytes(12);
  try {
    // AES protege o texto; RSA protege somente a chave AES.
    const aes = createCipheriv('aes-256-gcm', chave, iv, { authTagLength: 16 });
    const ciphertext = Buffer.concat([aes.update(texto), aes.final()]);
    const encryptedKey = publicEncrypt({
      key: bobPublica, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256',
    }, chave);
    return {
      version: 1, sender: 'alice', recipient: 'bob', certificate: structuredClone(certificado),
      messageHash: resumo.toString('hex'), signature: assinatura,
      encryptedKey: encryptedKey.toString('base64'), iv: iv.toString('base64'),
      authTag: aes.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    chave.fill(0);
  }
}

// Alice pública deve ter sido autenticada pela CA antes de chamar esta função.
export function abrirPacote(pacote, bobPrivada, alicePublica) {
  if (typeof pacote.messageHash !== 'string' || !/^[a-f0-9]{64}$/.test(pacote.messageHash)) {
    throw new Error('Hash SHA-256 inválido.');
  }
  const resumo = Buffer.from(pacote.messageHash, 'hex');
  if (!verificarAssinatura(resumo, pacote.signature, alicePublica)) {
    throw new Error('Assinatura da mensagem inválida.');
  }

  let chave;
  try {
    chave = privateDecrypt({
      key: bobPrivada, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256',
    }, lerBase64(pacote.encryptedKey));
    if (chave.length !== 32) throw new Error();
  } catch {
    throw new Error('Não foi possível recuperar a chave AES com a chave privada de Bob.');
  }

  try {
    const iv = lerBase64(pacote.iv, 12);
    const tag = lerBase64(pacote.authTag, 16);
    const ciphertext = lerBase64(pacote.ciphertext);
    let texto;
    try {
      const aes = createDecipheriv('aes-256-gcm', chave, iv, { authTagLength: 16 });
      aes.setAuthTag(tag);
      // final() deve validar a tag antes de qualquer texto ser retornado.
      texto = Buffer.concat([aes.update(ciphertext), aes.final()]);
    } catch {
      throw new Error('Falha AES-GCM: conteúdo, IV ou tag adulterados.');
    }
    if (!timingSafeEqual(hash(texto), resumo)) throw new Error('Hash da mensagem divergente.');
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(texto);
  } finally {
    chave.fill(0);
  }
}
