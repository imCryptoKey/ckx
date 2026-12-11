/** CKX SDK 可选浏览器 helper（canvas）—— 与 `dist/ckx-png.esm.js` 对应。仅浏览器可用。 */

import type { CkxImageData } from './ckx';

/** PNG/JPEG 等图片 Blob → RGBA（可直接传给 `encryptToImage`）。 */
export declare function loadImageData(blob: Blob): Promise<CkxImageData>;
/** RGBA（含 `encryptToImage` 的返回值）→ 无损 PNG Blob（隐写必须用 PNG）。 */
export declare function imageDataToPngBlob(image: CkxImageData): Promise<Blob>;
/** 生成演示/测试用载体图（渐变 + 轻噪声）。 */
export declare function generateCarrierImageData(size: number): CkxImageData;
/** 依据所需字节数挑选最小方形载体边长（256–4096，64 对齐；按文本介质估算）。 */
export declare function autoCarrierSize(requiredBytes: number): number;
