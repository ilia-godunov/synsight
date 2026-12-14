// SPDX-License-Identifier: Apache-2.0
#include "synsight/monitor_config.hpp"

#include <utility>

namespace synsight {

MonitorConfig::MonitorConfig(EventCallback event_callback)
    : event_callback(std::move(event_callback)) {}

}  // namespace synsight
