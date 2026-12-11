/**
 * CKX SDK 可选浏览器 helper（**仅浏览器**，需要 canvas / createImageBitmap）。
 *
 * 核心 `ckx.esm.js` 保持零 DOM、零 Node 依赖，只收发 RGBA 像素；PNG 与 canvas 的
 * 编解码放在本入口，第三方按需加载：
 *
 * ```js
 * import * as CKX from './ckx.esm.js';
 * import { loadImageData, imageDataToPngBlob } from './ckx-png.esm.js';
 *
 * const image = await loadImageData(pngFile);                        // Blob → RGBA
 * const out = await CKX.encryptToImage(binaryBytes, pw, meta, image); // → RGBA（新对象）
 * const png = await imageDataToPngBlob(out);                         // RGBA → PNG Blob
 * ```
 */

import {
  autoCarrierSize,
  generateCarrierImageData,
  imageDataToPngBlob as coreImageDataToPngBlob,
  loadImageData,
} from '../../../src/ckx/png';
import type { CkxImageData } from './index';

export { autoCarrierSize, generateCarrierImageData, loadImageData };
export type { CkxImageData };

/** SDK 产出的 RGBA 缓冲是普通对象；canvas `putImageData` 需要原生 `ImageData`。 */
const toNativeImageData = (image: CkxImageData): ImageData => {
  if (typeof ImageData !== 'undefined' && image instanceof ImageData) return image;
  return new ImageData(new Uint8ClampedArray(image.data), image.width, image.height);
};

/**
 * RGBA（SDK 的 `CkxImageData`，含 `encryptToImage` 的返回值）→ 无损 PNG Blob。
 * 内部会先转换为原生 `ImageData`，因此两种形态都能直接传入。
 */
export const imageDataToPngBlob = (image: CkxImageData): Promise<Blob> =>
  coreImageDataToPngBlob(toNativeImageData(image));
