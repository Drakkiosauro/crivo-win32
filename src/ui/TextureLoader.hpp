// Decodes embedded PNG RCDATA resources into DirectX 11 shader resource views via WIC.
#pragma once

#include <d3d11.h>
#include <windows.h>

namespace crivo::ui {

struct GpuTexture {
    ID3D11ShaderResourceView* srv = nullptr;
    int width = 0;
    int height = 0;

    bool valid() const noexcept { return srv != nullptr && width > 0 && height > 0; }
    void release() noexcept {
        if (srv) { srv->Release(); srv = nullptr; }
        width = 0;
        height = 0;
    }
};

struct UiTextures {
    GpuTexture mark;
    GpuTexture hero;
    GpuTexture xrayDrop;
    GpuTexture vaultEmpty;

    void loadAll(HINSTANCE instance, ID3D11Device* device);
    void releaseAll() noexcept;
};

GpuTexture loadPngFromResource(HINSTANCE instance, int resourceId, ID3D11Device* device);

} // namespace crivo::ui
