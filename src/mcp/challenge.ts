/** The 401 for `/mcp`, the same from the Worker and the object (RFC 9728, RFC 6750). */
export function bearerChallenge(issuer: URL, presented: boolean): Response {
  const error = presented ? `, error="invalid_token"` : "";
  return new Response(null, {
    status: 401,
    headers: {
      "WWW-Authenticate": `Bearer realm="OAuth", resource_metadata="${issuer.origin}/.well-known/oauth-protected-resource/mcp"${error}, scope="mcp"`,
      "Cache-Control": "no-store",
    },
  });
}
