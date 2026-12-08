import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { gerarChaves, criarPacote } from './security.js';
import { emitirCertificado } from './certificates.js';
import { receberPacote } from './bob.js';

async function main() {
  const data = new URL('../data/', import.meta.url);
  await mkdir(data, { recursive: true, mode: 0o700 });
  const novo = (await readdir(data)).length === 0;
  let ca, alice, bob, certificado;
  if (novo) {
    ca = gerarChaves();
    alice = gerarChaves();
    bob = gerarChaves();
    certificado = emitirCertificado('alice', alice.publicKey, ca.privateKey);
    for (const pasta of ['ca/', 'alice/', 'bob/']) {
      await mkdir(new URL(pasta, data), { mode: 0o700 });
    }
    const arquivos = {
      'ca/private.pem': ca.privateKey, 'ca/public.pem': ca.publicKey,
      'alice/private.pem': alice.privateKey, 'alice/public.pem': alice.publicKey,
      'alice/certificate.json': JSON.stringify(certificado, null, 2),
      'alice/bob-public.pem': bob.publicKey,
      'bob/private.pem': bob.privateKey, 'bob/public.pem': bob.publicKey,
      'bob/ca-public.pem': ca.publicKey,
    };
    for (const [nome, conteudo] of Object.entries(arquivos)) {
      await writeFile(new URL(nome, data), conteudo, { mode: 0o600, flag: 'wx' });
    }
  } else {
    // Reutiliza as identidades existentes, sem trocar chaves ou a CA confiável.
    const ler = (nome) => readFile(new URL(nome, data), 'utf8');
    ca = { privateKey: await ler('ca/private.pem'), publicKey: await ler('bob/ca-public.pem') };
    alice = { privateKey: await ler('alice/private.pem'), publicKey: await ler('alice/public.pem') };
    bob = { privateKey: await ler('bob/private.pem'), publicKey: await ler('alice/bob-public.pem') };
    certificado = JSON.parse(await ler('alice/certificate.json'));
  }

  const valido = criarPacote('Olá, Bob! Mensagem segura para SA28S.', alice.privateKey, bob.publicKey, certificado);
  receberPacote(valido, bob.privateKey, ca.publicKey);
  const conteudo = structuredClone(valido);
  const assinatura = structuredClone(valido);
  for (const [pacote, campo] of [[conteudo, 'ciphertext'], [assinatura, 'signature']]) {
    const bytes = Buffer.from(pacote[campo], 'base64');
    bytes[0] ^= 1;
    pacote[campo] = bytes.toString('base64');
  }
  const adulterado = structuredClone(valido);
  adulterado.certificate.body.validUntil = new Date(Date.parse(certificado.body.validUntil) + 86400000).toISOString();
  const expirado = structuredClone(valido);
  expirado.certificate = emitirCertificado('alice', alice.publicKey, ca.privateKey, {
    inicio: new Date(Date.now() - 2 * 86400000).toISOString(),
    fim: new Date(Date.now() - 86400000).toISOString(),
  });
  const outraCa = structuredClone(valido);
  outraCa.certificate = emitirCertificado('alice', alice.publicKey, gerarChaves().privateKey);
  const exemplos = {
    'valida': valido, 'conteudo-adulterado': conteudo, 'assinatura-adulterada': assinatura,
    'certificado-adulterado': adulterado, 'certificado-expirado': expirado, 'ca-nao-confiavel': outraCa,
  };
  await mkdir(new URL('examples/', data), { recursive: true, mode: 0o700 });
  for (const [nome, pacote] of Object.entries(exemplos)) {
    await writeFile(new URL(`examples/${nome}.json`, data), JSON.stringify(pacote, null, 2) + '\n', { mode: 0o600 });
  }
  await writeFile(new URL('packet.json', data), JSON.stringify(valido, null, 2) + '\n', { mode: 0o600 });
  console.log(novo ? 'Chaves e certificado criados.' : 'Chaves e certificado existentes preservados.');
  console.log('Pacote e seis exemplos preparados. Inicie npm start e abra requests.http.');
}

main().catch((erro) => {
  console.error('Erro no setup:', erro.message);
  console.error('Se data/ estiver incompleta ou o certificado expirou, preserve a pasta antes de preparar novas identidades.');
  process.exitCode = 1;
});
