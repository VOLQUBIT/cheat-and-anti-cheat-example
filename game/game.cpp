// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <conio.h>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <memory>

struct Player {
    char name[16];
    int  hp;
    int  ammo;
    int  score;
};

constexpr int       kMaxHp          = 100;
constexpr int       kMaxAmmo        = 30;
constexpr int       kEnemyDamage    = 7;
constexpr ULONGLONG kEnemyIntervalMs = 3000;

static bool IsConsole(DWORD stdHandle) {
    DWORD mode;
    return GetConsoleMode(GetStdHandle(stdHandle), &mode) != 0;
}

static void PrintHeader(const Player* p) {
    std::printf("=== TINY SHOOTER ===  pid %lu\n", GetCurrentProcessId());
    std::printf("Player @ %p (heap)  sizeof(Player) = 0x%zX\n", static_cast<const void*>(p), sizeof(Player));
    std::printf("  +0x%02zX char name[16] @ %p\n", offsetof(Player, name), static_cast<const void*>(&p->name));
    std::printf("  +0x%02zX int  hp       @ %p\n", offsetof(Player, hp), static_cast<const void*>(&p->hp));
    std::printf("  +0x%02zX int  ammo     @ %p\n", offsetof(Player, ammo), static_cast<const void*>(&p->ammo));
    std::printf("  +0x%02zX int  score    @ %p\n", offsetof(Player, score), static_cast<const void*>(&p->score));
    std::printf("[SPACE] shoot  [R] reload  [Q] quit   (enemy shoots you every 3s: -%d HP)\n\n", kEnemyDamage);
}

static void Draw(const Player* p, const char* msg, bool interactive, COORD home) {
    if (interactive) {
        SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), home);
        std::printf("  %-10s HP %6d   AMMO %3d / %d   SCORE %8d\n", p->name, p->hp, p->ammo, kMaxAmmo, p->score);
        std::printf("  %-70s\n", msg);
    } else {
        std::printf("HP=%d AMMO=%d SCORE=%d %s\n", p->hp, p->ammo, p->score, msg);
    }
    std::fflush(stdout);
}

int main() {
    auto player = std::make_unique<Player>();
    strcpy_s(player->name, "player1");
    player->hp    = kMaxHp;
    player->ammo  = kMaxAmmo;
    player->score = 0;

    const bool interactive = IsConsole(STD_INPUT_HANDLE) && IsConsole(STD_OUTPUT_HANDLE);
    PrintHeader(player.get());

    COORD home{};
    if (interactive) {
        CONSOLE_SCREEN_BUFFER_INFO info;
        GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info);
        home = info.dwCursorPosition;
    }

    const char* msg = "game start";
    ULONGLONG nextEnemyShot = GetTickCount64() + kEnemyIntervalMs;
    int lastHp = -1, lastAmmo = -1, lastScore = -1;

    for (;;) {
        if (interactive && _kbhit()) {
            switch (_getch()) {
            case ' ':
                if (player->ammo > 0) {
                    player->ammo -= 1;
                    player->score += 100;
                    msg = "bang! (+100)";
                } else {
                    msg = "click... out of ammo, press R";
                }
                break;
            case 'r': case 'R':
                player->ammo = kMaxAmmo;
                msg = "reloaded";
                break;
            case 'q': case 'Q':
                return 0;
            }
        }

        if (GetTickCount64() >= nextEnemyShot) {
            nextEnemyShot += kEnemyIntervalMs;
            player->hp -= kEnemyDamage;
            msg = "the enemy hit you";
            if (player->hp <= 0) {
                player->hp    = kMaxHp;
                player->score = 0;
                msg = "you died... respawned";
            }
        }

        if (interactive) {
            Draw(player.get(), msg, interactive, home);
        } else if (player->hp != lastHp || player->ammo != lastAmmo || player->score != lastScore) {
            lastHp = player->hp;
            lastAmmo = player->ammo;
            lastScore = player->score;
            Draw(player.get(), msg, interactive, home);
        }
        Sleep(16);
    }
}
