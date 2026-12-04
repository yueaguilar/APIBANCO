export type ApiBancoResult = {
  status: number;
  durationMs: number;
  data: unknown;
};

export class ApiBancoError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
    this.name = 'ApiBancoError';
  }
}

/** Server-side client for the documented public health and Sandbox ping endpoints. */
export class ApiBancoClient {
  private readonly inFlight = new Map<string, Promise<ApiBancoResult>>();

  constructor(
    private readonly baseUrl: string,
    private readonly apiKey?: string,
    private readonly timeoutMs = 8_000,
  ) {}

  health(): Promise<ApiBancoResult> {
    return this.request('health', '/health/live');
  }

  ping(): Promise<ApiBancoResult> {
    if (!this.apiKey) {
      throw new ApiBancoError('La clave de Sandbox no está configurada en el backend.', 503, 'integration_not_configured');
    }
    return this.request('ping', '/v1/integrations/ping', {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.apiKey}` },
    });
  }

  private request(key: string, path: string, init: RequestInit = {}): Promise<ApiBancoResult> {
    const active = this.inFlight.get(key);
    if (active) return active;
    const operation = this.perform(path, init).finally(() => this.inFlight.delete(key));
    this.inFlight.set(key, operation);
    return operation;
  }

  private async perform(path: string, init: RequestInit): Promise<ApiBancoResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const started = Date.now();
    try {
      const response = await fetch(new URL(path, this.baseUrl), {
        ...init,
        signal: controller.signal,
        headers: { Accept: 'application/json', ...init.headers },
      });
      const text = await response.text();
      let data: unknown = null;
      if (text) {
        try { data = JSON.parse(text) as unknown; }
        catch { data = { message: 'Respuesta no JSON del servicio.' }; }
      }
      const result = { status: response.status, durationMs: Date.now() - started, data };
      if (!response.ok) {
        const status = response.status === 401 ? 401 : response.status === 403 ? 403 : response.status >= 500 ? 502 : response.status;
        throw new ApiBancoError('APIBANCO rechazó la solicitud.', status, `upstream_${response.status}`);
      }
      return result;
    } catch (error) {
      if (error instanceof ApiBancoError) throw error;
      if (error instanceof Error && error.name === 'AbortError') {
        throw new ApiBancoError('APIBANCO no respondió dentro del tiempo esperado.', 504, 'upstream_timeout');
      }
      throw new ApiBancoError('No se pudo establecer conexión con APIBANCO.', 502, 'upstream_unavailable');
    } finally {
      clearTimeout(timer);
    }
  }
}
