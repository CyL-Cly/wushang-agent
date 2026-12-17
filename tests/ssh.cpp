#include "ssh.hpp"
#include <gtest/gtest.h>
using namespace agent::ssh;
TEST(SSH, OpenSSH) {
  auto login = syslog("2026-12-17T08:32:15.134+08:00 host sshd-session[880]: Accepted publickey for root "
                      "from ::ffff:8.8.8.8 port 43511 ssh2: ED25519 SHA256:ignored",
                      1797467535);
  ASSERT_TRUE(login);
  EXPECT_EQ(login->ip(), "8.8.8.8");
  EXPECT_EQ(login->at(), 1797467535);
  EXPECT_EQ(login->method(), "publickey");
  EXPECT_EQ(login->user(), "root");
  EXPECT_EQ(login->port(), 43511);
  EXPECT_TRUE(syslog("Dec 17 08:32:15 host sshd[78]: Accepted password for a from 2001:db8::1 port 22 ssh2",
                     1797467535));
  EXPECT_FALSE(parse("Failed password for root from 8.8.8.8 port 2", 42));
  EXPECT_FALSE(parse("Accepted password for u from 8.8.8.8 port 65536", 42));
  EXPECT_FALSE(parse("Accepted password for u from invalid port 2", 42));
  EXPECT_FALSE(
      syslog("Dec 17 08:32:15 host app[78]: Accepted password for a from 8.8.8.8 port 22", 1797467535));
}
TEST(SSH, Dropbear) {
  auto login = syslog("Thu Dec 17 08:32:15 2026 authpriv.notice dropbear[122]: Pubkey auth succeeded for "
                      "'root' with key SHA256:test from 192.168.1.2:43941",
                      1797467535);
  ASSERT_TRUE(login);
  EXPECT_EQ(login->user(), "root");
  EXPECT_EQ(login->ip(), "192.168.1.2");
  EXPECT_TRUE(parse("Password auth succeeded for 'user' from [2001:db8::2]:56789", 42));
}
