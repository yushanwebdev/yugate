/** Seam for the gateway core (001 plan step 7). The library has checked the token by now. */
export const mcpHandler = {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 501 });
  },
};
