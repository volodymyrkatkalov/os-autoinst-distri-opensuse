use strict;
use warnings;
use Test::More;
use Test::Warnings;
use Test::MockModule;
use Test::Exception;
use virt_autotest::kernel;

my $header = <<'END';
S  | Name           | Type    | Version                 | Arch   | Repository
---+----------------+---------+-------------------------+--------+----------------
END

my $installed = "kernel-default-5.14.21-150400.24.255.1.x86_64\n";

subtest '[is_pkg_from_test_repo] released repository listed first' => sub {
    my $search = $header . <<'END';
i+ | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | 15-SP4-TERADATA
   | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | TEST_1
END
    ok is_pkg_from_test_repo($installed, $search), 'same build in released and TEST repository';
};

subtest '[is_pkg_from_test_repo] build only in a released repository' => sub {
    my $search = $header . <<'END';
i+ | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | 15-SP4-TERADATA
END
    ok !is_pkg_from_test_repo($installed, $search), 'no TEST repository offers the package';
};

subtest '[is_pkg_from_test_repo] older build installed' => sub {
    my $search = $header . <<'END';
v  | kernel-default | package | 5.14.21-150400.24.252.1 | x86_64 | 15-SP4-TERADATA
   | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | TEST_1
END
    ok !is_pkg_from_test_repo("kernel-default-5.14.21-150400.24.252.1.x86_64\n", $search), 'older build installed, TEST repository offers a newer one';
    ok !is_pkg_from_test_repo("kernel-default-5.14.21-150400.24.250.1.x86_64\n", $search), 'installed build differs from the TEST build';
};

subtest '[is_pkg_from_test_repo] several kernels installed' => sub {
    my $search = $header . <<'END';
i  | kernel-default | package | 5.14.21-150400.24.252.1 | x86_64 | 15-SP4-TERADATA
i+ | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | TEST_1
END
    my $both = "kernel-default-5.14.21-150400.24.252.1.x86_64\nkernel-default-5.14.21-150400.24.255.1.x86_64\n";
    ok is_pkg_from_test_repo($both, $search), 'one of the installed builds is the TEST build';
};

subtest '[is_pkg_from_test_repo] package not installed or not found' => sub {
    my $search = $header . "   | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | TEST_1\n";
    ok !is_pkg_from_test_repo("package kernel-default is not installed\n", $search), 'not installed';
    ok !is_pkg_from_test_repo($installed, ''), 'empty search output';
};

subtest '[validate_mu_package]' => sub {
    my @cmds;
    my $search = $header . "   | kernel-default | package | 5.14.21-150400.24.255.1 | x86_64 | TEST_1\n";
    my $mock = Test::MockModule->new('virt_autotest::kernel', no_auto => 1);
    $mock->redefine(validate_script_output => sub { push @cmds, $_[0] });
    $mock->redefine(script_output => sub {
            push @cmds, $_[0];
            return $_[0] =~ /rpm -q/ ? $installed : $search;
    });
    validate_mu_package('kernel-default', target => 'guest1');
    like $cmds[0], qr/^ssh root\@guest1 zypper if kernel-default$/, 'up-to-date check runs on the guest';
    like $cmds[1], qr/^ssh root\@guest1 rpm -q kernel-default$/, 'installed build is read on the guest';
    like $cmds[2], qr/^ssh root\@guest1 zypper search --match-exact --details kernel-default$/, 'offered builds are read on the guest';

    $mock->redefine(script_output => sub { return $_[0] =~ /rpm -q/ ? "kernel-default-5.14.21-150400.24.1.1.x86_64\n" : $search });
    throws_ok { validate_mu_package('kernel-default') } qr/not offered by any TEST repository/, 'dies when the build differs';
};

done_testing;
