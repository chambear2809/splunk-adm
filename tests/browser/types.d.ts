export {};

declare global {
  interface Window {
    __ADM_REQUESTS__?: { spl: string; earliest: string; latest: string }[];
    __ADM_APPD_ROWS__?: { index: string; _indextime: string; _raw: string }[];
    __ADM_APPD_NETWORK__?: {
      identity: Record<string, string | number>[];
      flows: Record<string, string | number>[];
    };
    __ADM_LAST_EARLIEST__?: unknown;
    __ADM_LAST_GRAPH_SEARCH__?: unknown;
    __ADM_DEPLOYMENT_READS__?: number;
    __ADM_ABORTED__?: number;
  }
}
