// Render entry points for Crivo's shell and seven content screens.
#pragma once

namespace crivo::ui {

class AppController;
class WindowApp;

void renderShell(AppController& app, WindowApp& window);
void renderOverview(AppController& app);
void renderScanner(AppController& app);
void renderXRay(AppController& app);
void renderProcesses(AppController& app);
void renderPersistence(AppController& app);
void renderQuarantine(AppController& app);
void renderSettings(AppController& app);

} // namespace crivo::ui
