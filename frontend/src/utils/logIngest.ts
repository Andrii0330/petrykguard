export type UploadValidation =
  | { allowed: true; reason?: undefined }
  | { allowed: false; reason: string };

export function validateUploadFile(fileName: string): UploadValidation {
  const extension = fileName.toLowerCase().match(/\.([^.]+)$/)?.[0] ?? '';
  if (['.log', '.txt', '.json', '.jsonl', '.xml'].includes(extension)) {
    return { allowed: true };
  }
  if (extension === '.csv') {
    return { allowed: false, reason: 'CSV parsing is pending backend support.' };
  }
  return {
    allowed: false,
    reason: 'Unsupported format. Use .log, .txt, .json, or .xml.',
  };
}

export function validateTimeRange(startTime: string, endTime: string): string | null {
  if (!startTime || !endTime) return null;
  const start = new Date(startTime);
  const end = new Date(endTime);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    return 'Enter valid start and end times.';
  }
  if (start.getTime() >= end.getTime()) {
    return 'Start time must be before end time.';
  }
  return null;
}

export function toUtcIso(localValue: string): string | null {
  if (!localValue) return null;
  const date = new Date(localValue);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function fromUtcToLocalInput(value: string): string {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const offset = date.getTimezoneOffset();
  return new Date(date.getTime() - offset * 60000).toISOString().slice(0, 16);
}

export function formatPresetRange(
  preset: '1h' | '6h' | '24h' | 'clear',
  now = new Date(),
): { startTime: string; endTime: string } | null {
  if (preset === 'clear') return null;
  const hours = preset === '1h' ? 1 : preset === '6h' ? 6 : 24;
  return {
    startTime: new Date(now.getTime() - hours * 60 * 60 * 1000).toISOString(),
    endTime: now.toISOString(),
  };
}
