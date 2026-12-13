import type {
  AnalysisResponse,
  ChatMessage,
  ChatResponse,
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
}): Promise<AnalysisResponse> {
  return requestJson<AnalysisResponse>('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      raw_logs: params.raw_logs,
      start_time: params.start_time || null,
      end_time: params.end_time || null,
    }),
  });
}

export async function analyzeUploadedFile(params: {
  file: File;
  start_time?: string | null;
  end_time?: string | null;
}): Promise<AnalysisResponse> {
  const form = new FormData();
  form.append('file', params.file);
  if (params.start_time) form.append('start_time', params.start_time);
  if (params.end_time) form.append('end_time', params.end_time);
  return requestJson<AnalysisResponse>('/api/analyze/upload', {
    method: 'POST',
    body: form,
  });
}

export async function sendAnalystChat(params: {
  question: string;
  analysis: AnalysisResponse;
  history: ChatMessage[];
}): Promise<ChatResponse> {
  return requestJson<ChatResponse>('/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
}
