"""
Views for user authentication and profile management
"""

from django.shortcuts import render, redirect
from django.contrib.auth import login, logout
from django.contrib.auth.views import LoginView
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.cache import cache
from django.views.generic import CreateView, UpdateView
from django.urls import reverse_lazy

from .forms import UserRegistrationForm, UserLoginForm, UserProfileForm
from .models import UserProfile

class RateLimitedLoginView(LoginView):
    """
    LoginView with brute-force protection.

    T2#16: 5 failed attempts per IP within 5 minutes → 429 for 10 minutes.

    Cache backend: Django's default (LocMemCache). On runserver this is
    process-wide; behind multiple gunicorn workers each worker has its own
    limit (weaker but not disabled). For production, set a shared CACHES
    backend in settings or swap in django-axes.
    """
    template_name = "accounts/login.html"   # adjust if your template lives elsewhere

    MAX_FAILURES = 5
    WINDOW_SECONDS = 5 * 60
    LOCKOUT_SECONDS = 10 * 60

    def post(self, request, *args, **kwargs):
        ip = self._client_ip(request)
        fail_key = f"login_fail:{ip}"
        lock_key = f"login_lock:{ip}"

        if cache.get(lock_key):
            return HttpResponse(
                "Too many failed login attempts. Try again in 10 minutes.",
                status=429,
                content_type="text/plain",
            )

        response = super().post(request, *args, **kwargs)

        if request.user.is_authenticated:
            # Reset counters on success
            cache.delete(fail_key)
            cache.delete(lock_key)
            return response

        # Failure path: response is a 200 render with form errors, or a 4xx
        fails = cache.get(fail_key, 0) + 1
        cache.set(fail_key, fails, timeout=self.WINDOW_SECONDS)
        if fails >= self.MAX_FAILURES:
            cache.set(lock_key, True, timeout=self.LOCKOUT_SECONDS)
            return HttpResponse(
                "Too many failed login attempts. Try again in 10 minutes.",
                status=429,
                content_type="text/plain",
            )
        return response

    @staticmethod
    def _client_ip(request):
        xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if xff:
            return xff.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "")

class RegisterView(CreateView):
    """User registration view"""
    form_class = UserRegistrationForm
    template_name = 'accounts/register.html'
    success_url = reverse_lazy('dashboard:index')
    
    def form_valid(self, form):
        """Save user and log them in"""
        response = super().form_valid(form)
        user = form.save()
        login(self.request, user)
        messages.success(self.request, f'Welcome {user.username}! Your account has been created.')
        return redirect(self.success_url)
    
    def form_invalid(self, form):
        """Add error message"""
        messages.error(self.request, 'Please correct the errors below.')
        return super().form_invalid(form)


class ProfileUpdateView(UpdateView):
    """Update user profile"""
    model = UserProfile
    form_class = UserProfileForm
    template_name = 'accounts/profile.html'
    success_url = reverse_lazy('accounts:profile')
    
    def get_object(self, queryset=None):
        """Get current user's profile"""
        return self.request.user.profile
    
    def form_valid(self, form):
        """Save profile and show success message"""
        messages.success(self.request, 'Profile updated successfully.')
        return super().form_valid(form)


@login_required
def profile_view(request):
    """View user profile"""
    if request.method == 'POST':
        form = UserProfileForm(request.POST, request.FILES, instance=request.user.profile)
        if form.is_valid():
            form.save()
            messages.success(request, 'Profile updated successfully.')
            return redirect('accounts:profile')
    else:
        form = UserProfileForm(instance=request.user.profile)
    
    context = {
        'form': form,
        'profile': request.user.profile,
    }
    
    return render(request, 'accounts/profile.html', context)


def logout_view(request):
    """Logout user"""
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('accounts:login')