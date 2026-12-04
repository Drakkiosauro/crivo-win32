// Uses Windows Imaging Component (wincodec.h) so Crivo needs no external image decoder.
#include "ui/TextureLoader.hpp"
#include "resource.h"

#include <wincodec.h>
#include <vector>

namespace crivo::ui {

GpuTexture loadPngFromResource(HINSTANCE instance, int resourceId, ID3D11Device* device) {
    GpuTexture out;
    if (!device) return out;

    HRSRC res = FindResourceW(instance, MAKEINTRESOURCEW(resourceId), RT_RCDATA);
    if (!res) return out;
    const DWORD size = SizeofResource(instance, res);
    HGLOBAL loaded = LoadResource(instance, res);
    if (!loaded || size == 0) return out;
    const void* bytes = LockResource(loaded);
    if (!bytes) return out;

    IWICImagingFactory* factory = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&factory))) || !factory) {
        return out;
    }

    IWICStream* stream = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* converter = nullptr;

    if (SUCCEEDED(factory->CreateStream(&stream)) &&
        SUCCEEDED(stream->InitializeFromMemory(reinterpret_cast<WICInProcPointer>(const_cast<void*>(bytes)), size)) &&
        SUCCEEDED(factory->CreateDecoderFromStream(stream, nullptr, WICDecodeMetadataCacheOnLoad, &decoder)) &&
        SUCCEEDED(decoder->GetFrame(0, &frame)) &&
        SUCCEEDED(factory->CreateFormatConverter(&converter)) &&
        SUCCEEDED(converter->Initialize(frame, GUID_WICPixelFormat32bppRGBA,
                                        WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) {
        UINT w = 0, h = 0;
        if (SUCCEEDED(converter->GetSize(&w, &h)) && w > 0 && h > 0) {
            const UINT stride = w * 4;
            std::vector<BYTE> pixels(static_cast<size_t>(stride) * h);
            if (SUCCEEDED(converter->CopyPixels(nullptr, stride, static_cast<UINT>(pixels.size()), pixels.data()))) {
                D3D11_TEXTURE2D_DESC desc{};
                desc.Width = w;
                desc.Height = h;
                desc.MipLevels = 1;
                desc.ArraySize = 1;
                desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
                desc.SampleDesc.Count = 1;
                desc.Usage = D3D11_USAGE_DEFAULT;
                desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

                D3D11_SUBRESOURCE_DATA init{};
                init.pSysMem = pixels.data();
                init.SysMemPitch = stride;

                ID3D11Texture2D* tex = nullptr;
                if (SUCCEEDED(device->CreateTexture2D(&desc, &init, &tex)) && tex) {
                    D3D11_SHADER_RESOURCE_VIEW_DESC srvDesc{};
                    srvDesc.Format = desc.Format;
                    srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
                    srvDesc.Texture2D.MipLevels = 1;
                    if (SUCCEEDED(device->CreateShaderResourceView(tex, &srvDesc, &out.srv))) {
                        out.width = static_cast<int>(w);
                        out.height = static_cast<int>(h);
                    }
                    tex->Release();
                }
            }
        }
    }

    if (converter) converter->Release();
    if (frame) frame->Release();
    if (decoder) decoder->Release();
    if (stream) stream->Release();
    factory->Release();
    return out;
}

void UiTextures::loadAll(HINSTANCE instance, ID3D11Device* device) {
    releaseAll();
    mark = loadPngFromResource(instance, IDR_PNG_MARK, device);
    hero = loadPngFromResource(instance, IDR_PNG_HERO, device);
    xrayDrop = loadPngFromResource(instance, IDR_PNG_XRAY_DROP, device);
    vaultEmpty = loadPngFromResource(instance, IDR_PNG_VAULT_EMPTY, device);
}

void UiTextures::releaseAll() noexcept {
    mark.release();
    hero.release();
    xrayDrop.release();
    vaultEmpty.release();
}

} // namespace crivo::ui
