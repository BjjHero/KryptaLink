#pragma once

#include <functional>
#include <string>

namespace kryptalink
{
void checkHubConfig(const std::string &path);
void runSecureHub(const std::string &path, const std::function<bool()> &stop);
} // namespace kryptalink
