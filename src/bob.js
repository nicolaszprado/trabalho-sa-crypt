import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { validarCertificado } from './certificates.js';
import { abrirPacote } from './security.js';

export function receberPacote(pacote, bobPrivada, caPublica) {
  if (pacote?.version !== 1 || pacote.sender !== 'alice' || pacote.recipient !== 'bob') {
    throw new Error('Versão, remetente ou destinatário inválidos.');
  }
  const alicePublica = validarCertificado(pacote.certificate, caPublica);
  return abrirPacote(pacote, bobPrivada, alicePublica);
}

async function main() {
  const data = new URL('../data/', import.meta.url);
  const bobPrivada = await readFile(new URL('bob/private.pem', data), 'utf8');
  const caPublica = await readFile(new URL('bob/ca-public.pem', data), 'utf8');
  const arquivo = process.argv[2];
  let resultado;
  if (arquivo) {
    // Permite validar a resposta de um GET feito manualmente, sem outro request.
    resultado = JSON.parse(await readFile(arquivo, 'utf8'));
  } else {
    const servidor = process.env.SERVER_URL ?? 'http://127.0.0.1:3000';
    const resposta = await fetch(`${servidor}/messages/bob`, { signal: AbortSignal.timeout(5000), redirect: 'error' });
    if (!resposta.ok) throw new Error(`Falha no recebimento: HTTP ${resposta.status}.`);
    resultado = await resposta.json();
  }
  if (!Array.isArray(resultado?.messages)) throw new Error('Resposta deve conter a lista messages.');
  if (resultado.messages.length === 0) console.log('Nenhuma mensagem pendente.');
  for (const pacote of resultado.messages) {
    try {
      const mensagem = receberPacote(pacote, bobPrivada, caPublica);
      console.log('Mensagem validada:', mensagem);
    } catch (erro) {
      console.error('Mensagem rejeitada:', erro.message);
      process.exitCode = 1;
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((erro) => {
    console.error('Erro em Bob:', erro.message);
    process.exitCode = 1;
  });
}
