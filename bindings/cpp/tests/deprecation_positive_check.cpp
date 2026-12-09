// T-334: the m=163 entry points must stay deprecated. A ctest builds this file with deprecation
// warnings as errors and passes only if the compiler prints the deprecation message.

#include "dstu/dstu.hpp"

void UsesTheLegacyCurve() { (void)dstu::SigningKey::Generate(); }
