/**
 * Form validation copy.
 * - Page-specific messages live in the matching domain module (e.g. users.form.nameRequired);
 * - These keys are also used by the global zod error map as the fallback for default issues.
 */
export default {
  validation: {
    captchaUnavailable: 'Could not load the CAPTCHA. Please try again.',
    codeSendFailed: 'Could not send the verification code. Please try again.',
    email: 'Please enter a valid email address',
    integer: 'Please enter an integer',
    invalidFormat: 'Invalid format',
    invalidOption: 'Invalid option',
    invalidType: 'Invalid type',
    invalidUrl: 'Please enter a valid URL',
    max: 'Must be no greater than {max}',
    min: 'Must be no less than {min}',
    passwordMaxBytes: 'Password is too long. Try a shorter one.',
    passwordStrength: 'Password strength: {score}/5',
    required: 'This field is required',
    tooLong: 'Must be at most {max} characters',
    tooShort: 'Must be at least {min} characters',
  },
};
