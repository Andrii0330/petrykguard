import type {
  AnalysisResponse,
  ChatMessage,
  ChatResponse,
  LlmConfigOverride,
  LlmTestResponse,
  SampleInfo,
} from '../types/soc';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(text || `HTTP ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}

export async function fetchHealth(): Promise<{
  status: string;
  mitre_techniques_loaded: number;
  llm_mode: string;
}> {
  return requestJson('/api/health');
}

export async function fetchSamples(): Promise<SampleInfo[]> {
  const data = await requestJson<{ samples: SampleInfo[] }>('/api/samples');
  return data.samples;
}

export async function fetchSampleContent(id: string): Promise<string> {
  const data = await requestJson<{ id: string; raw_logs: string }>(
    `/api/samples/${encodeURIComponent(id)}`
  );
  return data.raw_logs;
}

export async function analyzeRawLogs(params: {
  raw_logs: string;
  start_time?: string | null;
  end_time?: string | null;
  correlation_window_minutes?: number;
  llm_config?: LlmConfigOverride | null;
}): Promise<AnalysisResponse> {
  return requestJson<AnalysisResponse>('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      raw_logs: params.raw_logs,
      start_time: params.start_time || null,
      end_time: params.end_time || null,
      ...(params.correlation_window_minutes
        ? { correlation_window_minutes: params.correlation_window_minutes }
        : {}),
      llm_config: params.llm_config || null,
    }),
  });
}

export async function analyzeUploadedFile(params: {
  file: File;
  start_time?: string | null;
  end_time?: string | null;
  llm_config?: LlmConfigOverride | null;
}): Promise<AnalysisResponse> {
  const form = new FormData();
  form.append('file', params.file);
  if (params.start_time) form.append('start_time', params.start_time);
  if (params.end_time) form.append('end_time', params.end_time);
  if (params.llm_config) {
    form.append('llm_provider', params.llm_config.provider);
    if (params.llm_config.api_key) form.append('llm_api_key', params.llm_config.api_key);
    if (params.llm_config.model) form.append('llm_model', params.llm_config.model);
    if (params.llm_config.base_url) form.append('llm_base_url', params.llm_config.base_url);
  }
  return requestJson<AnalysisResponse>('/api/analyze/upload', {
    method: 'POST',
    body: form,
  });
}

export async function testAiSettings(config: LlmConfigOverride): Promise<LlmTestResponse> {
  return requestJson<LlmTestResponse>('/api/ai/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(config),
  });
}

export async function sendAnalystChat(params: {
  question: string;
  analysis: AnalysisResponse;
  history: ChatMessage[];
  llm_config?: LlmConfigOverride | null;
}): Promise<ChatResponse> {
  return requestJson<ChatResponse>('/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
}
