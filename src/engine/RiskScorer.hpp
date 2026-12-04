// Contextual 0-100 risk scorer with anti-false-positive caps for dual-use tools and signed apps.
#pragma once

#include "core/Types.hpp"

namespace crivo::engine {

void evaluateRisk(AnalysisResult& result, Sensitivity sensitivity);

} // namespace crivo::engine
