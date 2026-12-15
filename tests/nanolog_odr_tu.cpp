#include "nanolog.hpp"

void emit_from_second_tu(int id) {
    LOG_INFO << "second_tu_info" << id;
    LOG_WARN << "second_tu_warn" << (id * 2);
}
