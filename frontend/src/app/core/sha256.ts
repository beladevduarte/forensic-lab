/** Limite para calcular no navegador: acima disso, informe o hash da aquisição à mão. */
export const BROWSER_HASH_LIMIT = 1024 ** 3;

/**
 * SHA-256 calculado antes do envio. O servidor compara com o que recebeu, então uma
 * corrupção no caminho vira recusa registrada em vez de evidência errada no caso.
 */
export async function sha256(file: Blob): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export const isSha256 = (v: string) => /^[0-9a-f]{64}$/i.test(v.trim());
