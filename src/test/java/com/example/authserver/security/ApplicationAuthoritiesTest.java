package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.Application;
import com.example.authserver.user.Permission;
import com.example.authserver.user.Role;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ApplicationAuthoritiesTest {

    private final Application studentApi = new Application("student-api", null);
    private final Application libraryApi = new Application("library-api", null);

    @Test
    void onlyRolesAndPermissionsOfTheRequestedApplication() {
        Role student = new Role(studentApi, "STUDENT", null);
        student.getPermissions().add(new Permission(studentApi, "student:read", null));
        student.getPermissions().add(new Permission(studentApi, "student_profile:read_own", null));

        Role member = new Role(libraryApi, "MEMBER", null);
        member.getPermissions().add(new Permission(libraryApi, "book:borrow", null));

        AppUser user = new AppUser("student1", "{hash}");
        user.addRole(student);
        user.addRole(member);

        assertThat(ApplicationAuthorities.of(user, "student-api"))
                .containsExactly("ROLE_STUDENT", "student:read", "student_profile:read_own");
        assertThat(ApplicationAuthorities.of(user, "library-api"))
                .containsExactly("ROLE_MEMBER", "book:borrow");
        assertThat(ApplicationAuthorities.of(user, "unknown-api")).isEmpty();
    }

    @Test
    void directPermissionsAreAddedOnlyForTheirApplication() {
        AppUser user = new AppUser("trainee1", "{hash}");
        user.addPermission(new Permission(studentApi, "course:write", null));
        user.addPermission(new Permission(libraryApi, "book:delete", null));

        assertThat(ApplicationAuthorities.of(user, "student-api")).containsExactly("course:write");
    }

    @Test
    void globalRolesAppearInEveryApplication() {
        AppUser user = new AppUser("ops", "{hash}");
        user.addRole(new Role(null, "SUPPORT", null));

        assertThat(ApplicationAuthorities.of(user, "student-api")).containsExactly("ROLE_SUPPORT");
        assertThat(ApplicationAuthorities.of(user, "library-api")).containsExactly("ROLE_SUPPORT");
    }
}
