// Small strict I420 decoder CLI around the official Cisco OpenH264 DLL.
// Built from OpenH264 v2.5.0 public headers; the DLL is loaded at runtime.
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "codec_api.h"

namespace {

using CreateDecoderFn = long (__cdecl*)(ISVCDecoder**);
using DestroyDecoderFn = void (__cdecl*)(ISVCDecoder*);

struct StartCode {
  size_t offset;
  size_t length;
};

std::vector<StartCode> FindStartCodes(const std::vector<unsigned char>& input) {
  std::vector<StartCode> out;
  const size_t n = input.size();
  for (size_t i = 0; i + 2 < n;) {
    if (input[i] == 0 && input[i + 1] == 0 && input[i + 2] == 1) {
      out.push_back({i, 3});
      i += 3;
    } else if (i + 3 < n && input[i] == 0 && input[i + 1] == 0 &&
               input[i + 2] == 0 && input[i + 3] == 1) {
      out.push_back({i, 4});
      i += 4;
    } else {
      ++i;
    }
  }
  return out;
}

bool WritePlane(FILE* out, const unsigned char* base, int stride, int rows,
                int row_bytes) {
  if (stride <= 0 || row_bytes < 0 || rows < 0) return false;
  for (int row = 0; row < rows; ++row) {
    if (row_bytes > 0 &&
        std::fwrite(base + static_cast<size_t>(row) * stride, 1, row_bytes,
                    out) != static_cast<size_t>(row_bytes)) {
      return false;
    }
  }
  return true;
}

bool WriteFrame(FILE* out, const SBufferInfo& info, uint64_t* output_bytes) {
  if (info.iBufferStatus != 1 || info.pDst[0] == nullptr ||
      info.pDst[1] == nullptr || info.pDst[2] == nullptr) {
    std::fprintf(stderr, "decoder produced an incomplete frame\n");
    return false;
  }
  const int width = info.UsrData.sSystemBuffer.iWidth;
  const int height = info.UsrData.sSystemBuffer.iHeight;
  const int stride_y = info.UsrData.sSystemBuffer.iStride[0];
  const int stride_uv = info.UsrData.sSystemBuffer.iStride[1];
  if (width <= 0 || height <= 0 || (width & 1) != 0 || (height & 1) != 0) {
    std::fprintf(stderr, "unexpected I420 dimensions %dx%d\n", width, height);
    return false;
  }
  const int chroma_width = width / 2;
  const int chroma_height = height / 2;
  if (!WritePlane(out, info.pDst[0], stride_y, height, width) ||
      !WritePlane(out, info.pDst[1], stride_uv, chroma_height, chroma_width) ||
      !WritePlane(out, info.pDst[2], stride_uv, chroma_height, chroma_width)) {
    std::fprintf(stderr, "failed to write decoded I420 frame\n");
    return false;
  }
  *output_bytes += static_cast<uint64_t>(width) * height +
                   2ULL * chroma_width * chroma_height;
  return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc != 4) {
    std::fwprintf(stderr, L"usage: openh264_decode <openh264.dll> <input.h264> <output.yuv>\n");
    return 64;
  }
  HMODULE library = LoadLibraryW(argv[1]);
  if (library == nullptr) {
    std::fwprintf(stderr, L"cannot load OpenH264 DLL (error %lu)\n", GetLastError());
    return 2;
  }
  auto create_decoder =
      reinterpret_cast<CreateDecoderFn>(GetProcAddress(library, "WelsCreateDecoder"));
  auto destroy_decoder =
      reinterpret_cast<DestroyDecoderFn>(GetProcAddress(library, "WelsDestroyDecoder"));
  if (create_decoder == nullptr || destroy_decoder == nullptr) {
    std::fprintf(stderr, "OpenH264 DLL is missing decoder exports\n");
    FreeLibrary(library);
    return 2;
  }

  FILE* input_file = _wfopen(argv[2], L"rb");
  if (input_file == nullptr) {
    std::fwprintf(stderr, L"cannot open input: %ls\n", argv[2]);
    FreeLibrary(library);
    return 2;
  }
  if (std::fseek(input_file, 0, SEEK_END) != 0) {
    std::fprintf(stderr, "cannot seek input\n");
    std::fclose(input_file);
    FreeLibrary(library);
    return 2;
  }
  const long input_length = std::ftell(input_file);
  std::rewind(input_file);
  if (input_length <= 0) {
    std::fprintf(stderr, "input is empty\n");
    std::fclose(input_file);
    FreeLibrary(library);
    return 2;
  }
  std::vector<unsigned char> input(static_cast<size_t>(input_length));
  if (std::fread(input.data(), 1, input.size(), input_file) != input.size()) {
    std::fprintf(stderr, "cannot read input\n");
    std::fclose(input_file);
    FreeLibrary(library);
    return 2;
  }
  std::fclose(input_file);

  const std::vector<StartCode> nals = FindStartCodes(input);
  if (nals.empty()) {
    std::fprintf(stderr, "input contains no Annex B start codes\n");
    FreeLibrary(library);
    return 2;
  }

  ISVCDecoder* decoder = nullptr;
  if (create_decoder(&decoder) != 0 || decoder == nullptr) {
    std::fprintf(stderr, "WelsCreateDecoder failed\n");
    FreeLibrary(library);
    return 2;
  }

  SDecodingParam params{};
  params.sVideoProperty.size = sizeof(params.sVideoProperty);
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_DEFAULT;
  params.uiTargetDqLayer = static_cast<uint8_t>(-1);
  params.eEcActiveIdc = ERROR_CON_DISABLE;
  int trace_level = WELS_LOG_WARNING;
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
  int thread_count = 0;
  decoder->SetOption(DECODER_OPTION_NUM_OF_THREADS, &thread_count);
  if (decoder->Initialize(&params) != 0) {
    std::fprintf(stderr, "decoder initialization failed\n");
    destroy_decoder(decoder);
    FreeLibrary(library);
    return 2;
  }

  FILE* output_file = _wfopen(argv[3], L"wb");
  if (output_file == nullptr) {
    std::fwprintf(stderr, L"cannot open output: %ls\n", argv[3]);
    decoder->Uninitialize();
    destroy_decoder(decoder);
    FreeLibrary(library);
    return 2;
  }

  uint64_t timestamp = 0;
  uint64_t frames = 0;
  uint64_t output_bytes = 0;
  uint64_t total_bytes = 0;
  int exit_code = 0;
  for (size_t k = 0; k < nals.size(); ++k) {
    const size_t begin = nals[k].offset;
    const size_t end = (k + 1 < nals.size()) ? nals[k + 1].offset : input.size();
    unsigned char* planes[3] = {nullptr, nullptr, nullptr};
    SBufferInfo info{};
    info.uiInBsTimeStamp = ++timestamp;
    const DECODING_STATE state = decoder->DecodeFrameNoDelay(
        input.data() + begin, static_cast<int>(end - begin), planes, &info);
    total_bytes += end - begin;
    if (state != dsErrorFree) {
      std::fprintf(stderr, "decode error 0x%x at NAL %zu (offset %zu)\n",
                   static_cast<unsigned>(state), k, begin);
      exit_code = 3;
      break;
    }
    if (info.iBufferStatus == 1) {
      if (!WriteFrame(output_file, info, &output_bytes)) {
        exit_code = 3;
        break;
      }
      ++frames;
    }
  }

  while (exit_code == 0) {
    int remaining = 0;
    decoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &remaining);
    if (remaining <= 0) break;
    unsigned char* planes[3] = {nullptr, nullptr, nullptr};
    SBufferInfo info{};
    info.uiInBsTimeStamp = ++timestamp;
    const DECODING_STATE state = decoder->FlushFrame(planes, &info);
    if (state != dsErrorFree) {
      std::fprintf(stderr, "decode error 0x%x while flushing\n", static_cast<unsigned>(state));
      exit_code = 3;
      break;
    }
    if (info.iBufferStatus == 1) {
      if (!WriteFrame(output_file, info, &output_bytes)) {
        exit_code = 3;
        break;
      }
      ++frames;
    } else {
      break;
    }
  }

  if (std::fflush(output_file) != 0) {
    std::fprintf(stderr, "failed to flush output\n");
    exit_code = 3;
  }
  std::fclose(output_file);
  decoder->Uninitialize();
  destroy_decoder(decoder);
  FreeLibrary(library);

  if (exit_code == 0) {
    std::printf("{\"decoder\":\"OpenH264\",\"frames\":%llu,\"bytes\":%llu,\"input_nals\":%zu}\n",
                static_cast<unsigned long long>(frames),
                static_cast<unsigned long long>(output_bytes), nals.size());
  } else {
    _wremove(argv[3]);
  }
  return exit_code;
}
